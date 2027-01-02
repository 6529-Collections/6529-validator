//! Shared account rule changes by proposal (rule version 15, proposed)
//! through `/v1/draft` and `/v1/ops`: PROPOSAL_CREATE at opVersion 2 and
//! PROPOSAL_APPROVE at opVersion 3 drafted in the primary type of the pair
//! their body names, a pair with no type refused at the draft, and the
//! variant forms listed with one case a pair.

use super::*;
use chain_tx::ops::code;

/// The row's preview (`Rules::proposal_actions_preview`) at every slot.
fn pa_views(s: &State) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|_| Rules::proposal_actions_preview(NID));
    v.schedule = Arc::new(sched);
    v
}

fn req(op_version: u64, body: J, signer: &Wallet) -> serde_json::Map<String, J> {
    let r = json!({ "opType": code::PROPOSAL_CREATE, "opVersion": op_version, "signer": h(&signer.address()), "body": body });
    r.as_object().unwrap().clone()
}

#[test]
fn a_rule_change_proposal_drafts_in_its_pairs_type() {
    let s = state();
    let views = pa_views(&s);
    let w = Wallet::from_seed(b"proposal actions draft");
    let cancel = |op_type: u16| {
        json!({
            "account": h32(&[0x5a; 32]),
            "expiresAt": T0 + 86_400_000,
            "opType": op_type,
            "opVersion": 1,
            "action": { "kind": 2, "proposalId": h32(&ZERO32) },
            "creatorIndices": [],
        })
    };
    let d = super::super::draft::build_draft(&views, &req(2, cancel(code::POLICY_CANCEL), &w), None).unwrap();
    assert_eq!(d["typedData"]["primaryType"], json!("ProposalCreate2PolicyCancel"));
    assert_eq!(d["opVersion"], json!(2));
    assert!(d["unsigned"].as_str().is_some_and(|u| u.len() > 200));
    // An Ethereum pair has no type at rule version 15: refused at the draft.
    let err = super::super::draft::build_draft(&views, &req(2, cancel(0x0D03), &w), None).unwrap_err();
    assert_eq!(err.status, 400, "{err:?}");
    // `/v1/ops` lists the variant forms with one case a pair.
    let ops = super::super::draft::ops_json(&views).unwrap();
    let rows = ops["ops"].as_array().unwrap();
    let create2 =
        rows.iter().find(|r| r["opType"] == json!(code::PROPOSAL_CREATE) && r["opVersion"] == json!(2)).unwrap();
    assert_eq!(create2["variant"]["caseType"], json!("pair"));
    assert_eq!(create2["variant"]["cases"].as_array().unwrap().len(), 4);
    assert_eq!(create2["principalZero"], json!(true));
    assert!(!rows.iter().any(|r| r["opType"] == json!(code::PROPOSAL_CREATE) && r["opVersion"] == json!(1)), "retired");
}

/// A schemaVersion 2 payment proposal through `/v1/proposal/{id}` and its
/// shared account's list: the payment in full, its memo among it (which a
/// bearer approval's `ApproveProposal` signs), on the page and in the row.
#[test]
fn a_payment_proposal_shows_its_payment_and_memo() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{Principal, Proposal, Proposal2};
    use chain_tx::ops::{BalanceTransfer, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, PAIR_TRANSFER};
    let mut s = state();
    let shared = [0x5a; 32];
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&shared), &pr).unwrap();
    let rules = Rules::proposal_actions_preview(NID);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount: 250,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: [0x6d; 32],
    });
    let id = [0x77; 32];
    let p = Proposal2 {
        account: shared,
        op_type: PAIR_TRANSFER.0,
        op_version: PAIR_TRANSFER.1,
        action_hash: pay.hash().unwrap(),
        action: pay.encode().unwrap(),
        class: 1,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    let page = super::super::proposals::proposal(&s, &rules, &NID, &id, T0).unwrap();
    assert_eq!(page["schemaVersion"], json!(2));
    assert_eq!(page["action"]["amount"], json!("250"));
    assert_eq!(page["action"]["memo"], json!(h32(&[0x6d; 32])));
    assert_eq!(page["action"]["to"]["kind"], json!("address"));
    let list = super::super::proposals::of_account(&s, &rules, &shared, T0).unwrap();
    let row = &list.as_array().unwrap()[0];
    assert_eq!(row["proposalId"], json!(h32(&id)));
    assert_eq!(row["action"], page["action"], "the row's payment is the page's");
}

/// A member's take-back entry on `/v1/proposal/{id}`: member 0's entry of
/// mark 0, its bit clear, reads `takenBack`, its `mark` the stored "0";
/// member 1, approved with its mark, and member 2, with no entry, read
/// `takenBack` false.
#[test]
fn a_take_back_entry_shows_as_taken_back() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, MemberMark, Principal, Proposal, Proposal2};
    use chain_tx::ops::{BalanceTransfer, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, PAIR_TRANSFER};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    let mut s = state();
    let shared = [0x5b; 32];
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&shared), &pr).unwrap();
    let key = |x: u8| PolicyMember { kind: 1, id: address_word(&[x; 20]) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let all = || vec![m(0), m(1), m(2), PolicyNode::new(node::ALL, vec![0, 1, 2], vec![])];
    let members = vec![key(0x31), key(0x32), key(0x33)];
    let pol = Policy::from_rules(members, vec![(class::MONEY, all()), (class::POLICY, all())]);
    chain_exec::policy::put(&mut s, &shared, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &shared, T0).unwrap().unwrap()).unwrap();
    let rules = Rules::proposal_actions_preview(NID);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount: 250,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: ZERO32,
    });
    let id = [0x78; 32];
    let p = Proposal2 {
        account: shared,
        op_type: PAIR_TRANSFER.0,
        op_version: PAIR_TRANSFER.1,
        action_hash: pay.hash().unwrap(),
        action: pay.encode().unwrap(),
        class: 1,
        policy_hash: hash,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        member_bits: 0b010,
        marks: vec![MemberMark { member: 0, mark: 0 }, MemberMark { member: 1, mark: 7 }],
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    let page = super::super::proposals::proposal(&s, &rules, &NID, &id, T0).unwrap();
    let row = |i: usize| (page["members"][i]["mark"].clone(), page["members"][i]["takenBack"].clone());
    assert_eq!(row(0), (json!("0"), json!(true)), "{page}");
    assert_eq!(row(1), (json!("7"), json!(false)));
    assert_eq!(row(2), (json!(null), json!(false)));
}

/// Shared account S of A and B, whose MONEY rule is "both, then a 48-hour
/// wait", with a schemaVersion 2 payment proposal A and B approved (B as a
/// member, its approval holding key K of B's own wallet rules) and a
/// schemaVersion 1 one beside it, through the router: `GET /v1/proposal`
/// lists the keys B's counting approval holds; `POST /v1/describe` of a
/// bearer approval (PROPOSAL_APPROVE opVersion 1) signed over the digest
/// that read gives reads as A's, a member's, with nothing refused, and
/// B's, whose wallet has rules of its own, fails 0x220C at its entry, as
/// for the schemaVersion 1 proposal, which describes as before. A member
/// approval (opVersion 3) reads its member and whether its approval
/// counts, and wrong terms (0x220C, field 6) and a close of a payment
/// (field 7) are refused before anything is signed.
#[test]
fn a_bearer_and_a_member_approval_of_a_payment_proposal_describe() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, ApprovalKeys, MemberMark, Proposal, Proposal2};
    use chain_exec::wallet::{self, WalletRecord};
    use chain_tx::ops::{BalanceTransfer, ProposalCreate, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, ACT_APPROVE, ACT_CLOSE, PAIR_TRANSFER};
    use chain_tx::shared::{approve_digest, class, node, Policy, PolicyMember, PolicyNode};
    use chain_tx::wallet_rules::WalletPolicy;
    const X: B32 = [0xa7; 32];
    const S: B32 = [0x64; 32];
    let a = Wallet::from_seed(b"proposal actions describe a");
    let b = Wallet::from_seed(b"proposal actions describe b");
    let c = Wallet::from_seed(b"proposal actions describe c");
    let mut s = state();
    identity(&mut s, &X, &[c.address(), a.address(), b.address()], "");
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let mut money = both();
    money.push(PolicyNode::new(node::DELAY, vec![], 48u32.to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![2, 3], vec![]));
    let members = vec![key(&a.address()), key(&b.address())];
    let pol = Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, both())]);
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    // B's wallet has rules of its own: one key, K.
    let k = [0x5c; 20];
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let wp = WalletPolicy::from_rules(vec![key(&k)], vec![(class::MONEY, one()), (class::POLICY, one())], 0, 7);
    wallet::put(&mut s, &b.address(), &WalletRecord::first(wp), false).unwrap();
    let now = pa_views(&s).made_ms;
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, now).unwrap().unwrap()).unwrap();
    let pay = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1_000,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x59; 20]),
        // No memo: this rule set refuses a transfer memo at step 6 (field
        // 5), and a payment proposal's action takes those checks.
        memo: ZERO32,
    };
    let action = Action::Transfer(pay.clone());
    let id = [0x71; 32];
    let p = Proposal2 {
        account: S,
        rule_version: 15,
        op_type: PAIR_TRANSFER.0,
        op_version: PAIR_TRANSFER.1,
        action_hash: action.hash().unwrap(),
        action: action.encode().unwrap(),
        class: 1,
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 7 * 86_400_000,
        status: Proposal::OPEN,
        member_bits: 0b11,
        marks: vec![MemberMark { member: 1, mark: pax::mark_of(&s, &b.address(), now).unwrap() }],
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    typed::put(&mut s, &keys::approval_keys(&id, 1), &ApprovalKeys { keys: vec![k] }).unwrap();
    let v1_id = [0x72; 32];
    let v1 = Proposal {
        account: S,
        rule_version: 10,
        op_type: code::BALANCE_TRANSFER,
        action: pay.clone(),
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 86_400_000,
        status: Proposal::OPEN,
        ..Proposal::default()
    };
    typed::put(&mut s, &keys::proposal(&v1_id), &v1).unwrap();
    let hub = Hub::open(&dir("proposal-actions-describe")).unwrap();
    hub.set_views(pa_views(&s));

    // The read: B's approval counts and holds K; A's, with no mark, none.
    let page = ok(&hub, &format!("/v1/proposal/{}?at=head", h32(&id)))["data"].clone();
    assert_eq!((page["schemaVersion"].clone(), page["takesApprovals"].clone()), (json!(2), json!(true)), "{page}");
    assert_eq!(page["members"][0]["keys"], json!([]));
    assert_eq!(
        (page["members"][1]["counts"].clone(), page["members"][1]["keys"].clone()),
        (json!(true), json!([h(&k)]))
    );
    let terms = ProposalCreate { account: S, expires_at: p.expires_ms, op_type: p.op_type, action: pay.clone() };
    let digest = approve_digest(&NID, &id, &terms);
    assert_eq!(page["approve"]["digest"], json!(h32(&digest)), "the page's digest, 1.12's ApproveProposal");

    let draft = |op_version: u64, principal: Option<&B32>, signer: &Wallet, body: J| {
        let mut r = json!({ "opType": code::PROPOSAL_APPROVE, "opVersion": op_version, "signer": h(&signer.address()), "validForMs": 3_600_000u64, "body": body });
        if let Some(x) = principal {
            r["principal"] = json!(h32(x));
        }
        let r = post(&hub, "/v1/draft", &r);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["unsigned"].clone()
    };
    let describe = |unsigned: J| {
        let r = post(&hub, "/v1/describe", &json!({ "unsigned": unsigned, "signatures": [] }));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["effect"].clone()
    };

    // A bearer approval of the schemaVersion 2 payment, signed over the
    // page's digest and sent by C: A's, a member's, nothing refused.
    let sig_a = a.sign(&digest);
    let e = describe(draft(1, Some(&X), &c, json!({ "proposalId": h32(&id), "approvals": [h(&sig_a)] })));
    assert_eq!((e["kind"].clone(), e["schemaVersion"].clone()), (json!("proposal_approve"), json!(2)), "{e}");
    assert_eq!((e["closedWhy"].clone(), e["fails"].clone()), (J::Null, J::Null), "{e}");
    assert_eq!(e["approvers"], json!([{ "address": h(&a.address()), "member": true, "ownRules": false }]));
    // B's beside it: B's wallet has rules of its own, so 0x220C at entry 2.
    let sig_b = b.sign(&digest);
    let e = describe(draft(1, Some(&X), &c, json!({ "proposalId": h32(&id), "approvals": [h(&sig_a), h(&sig_b)] })));
    assert_eq!(e["approvers"][1], json!({ "address": h(&b.address()), "member": true, "ownRules": true }));
    let f = &e["fails"];
    assert_eq!((f["name"].clone(), f["detail"].clone()), (json!("PROPOSAL_APPROVAL_INVALID"), json!(2 << 16 | 2)));
    // The schemaVersion 1 proposal describes as before, over its own
    // digest; from rule version 15 it takes no approval (0x2208), as its
    // read says.
    let terms1 = ProposalCreate { account: S, expires_at: v1.expires_ms, op_type: v1.op_type, action: pay.clone() };
    let sig1 = a.sign(&approve_digest(&NID, &v1_id, &terms1));
    let e = describe(draft(1, Some(&X), &c, json!({ "proposalId": h32(&v1_id), "approvals": [h(&sig1)] })));
    assert_eq!((e["kind"].clone(), e["schemaVersion"].clone()), (json!("proposal_approve"), json!(1)), "{e}");
    assert_eq!(e["approvers"], json!([{ "address": h(&a.address()), "member": true, "ownRules": false }]));
    assert_eq!((e["closedWhy"].clone(), e["fails"]["name"].clone()), (json!("oldForm"), json!("PROPOSAL_CLOSED")));
    let old = ok(&hub, &format!("/v1/proposal/{}?at=head", h32(&v1_id)))["data"].clone();
    assert_eq!((old["takesApprovals"].clone(), old["closedWhy"].clone()), (json!(false), json!("oldForm")));
    // The record read decodes the schemaVersion 2 value by its own fields.
    let rec = ok(&hub, &format!("/v1/state/{}", h(&keys::proposal(&id))))["data"].clone();
    assert_eq!((rec["name"].clone(), rec["schemaVersion"].clone()), (json!("Proposal"), json!(2)), "{rec}");
    assert_eq!(rec["valueFields"]["marks"][0]["member"], json!(1), "{rec}");

    // A member approval (opVersion 3, principal zero) by A.
    let body3 = |expires: u64, act: u8| {
        json!({
            "proposalId": h32(&id),
            "account": h32(&S),
            "opType": PAIR_TRANSFER.0,
            "opVersion": PAIR_TRANSFER.1,
            "action": { "assetId": h32(&pay.asset_id), "amount": "1000", "recipientKind": 2, "recipient": h32(&pay.recipient), "memo": h32(&pay.memo) },
            "expiresAt": expires,
            "act": act,
        })
    };
    let e = describe(draft(3, None, &a, body3(p.expires_ms, ACT_APPROVE)));
    assert_eq!((e["kind"].clone(), e["act"].clone()), (json!("proposal_approve3"), json!("approve")), "{e}");
    assert_eq!((e["member"].clone(), e["approved"].clone(), e["counts"].clone()), (json!(0), json!(true), json!(true)));
    assert_eq!(e["fails"], J::Null, "{e}");
    // Terms that differ: 0x220C naming expiresAt (field 6).
    let e = describe(draft(3, None, &a, body3(p.expires_ms + 1, ACT_APPROVE)));
    assert_eq!(
        (e["fails"]["name"].clone(), e["fails"]["detail"].clone()),
        (json!("PROPOSAL_APPROVAL_INVALID"), json!(6 << 16))
    );
    // C, no member, closing a payment: 0x220C, field 7.
    let e = describe(draft(3, None, &c, body3(p.expires_ms, ACT_CLOSE)));
    assert_eq!((e["member"].clone(), e["fails"]["detail"].clone()), (J::Null, json!(7 << 16)), "{e}");
}

/// The row's preview, at rule version 15, with co-signing opened over it at
/// its own rule version (`chain_tx::cosign::opened`; the table's row 17
/// opens it over row 16): rule version 17's take-back.
fn take_back_rules() -> Rules {
    let r = Rules::proposal_actions_preview(NID);
    let at = r.version;
    chain_tx::cosign::opened(r, at)
}

/// `take_back_rules` at every slot.
fn take_back_views(s: &State) -> Views {
    let mut v = views_of(s, None);
    let sched =
        Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| take_back_rules());
    v.schedule = Arc::new(sched);
    v
}

/// Rule version 17's take-back through `/v1/describe`: member A's take-back
/// entry {0, 0} on a schemaVersion 2 payment proposal. Each approver of a
/// bearer approval says whether its member's entry stands (`takenBack`),
/// and A's is refused 0x220C, field 2 and its entry, as the handler refuses
/// it: alone at entry 1, behind B's at entry 2; B's alone is not. The first
/// refusal stands, as in the handler: O's, a wallet with rules of its own,
/// at entry 1 before A's at entry 2, and a proposal past its expiresMs,
/// 0x2208 naming field 1, before A's entry. A closed proposal's approvers,
/// past its expiresMs or under rules no longer in force ("rulesChanged"),
/// say no `takenBack`: its entries hold the member indices of the policy it
/// was made under, which may no longer be in force. C, X's wallet and no
/// member, is not taken back. A's own APPROVE at opVersion 3 says
/// `takenBack` and is refused nothing. At rule version 15 no effect says
/// `takenBack`, and A's entry refuses nothing.
#[test]
fn a_take_back_entry_refuses_the_bearer_approval_in_describe() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, MemberMark, Proposal, Proposal2};
    use chain_exec::wallet::WalletRecord;
    use chain_tx::ops::{BalanceTransfer, ProposalCreate, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, ACT_APPROVE, PAIR_TRANSFER};
    use chain_tx::shared::{approve_digest, class, node, Policy, PolicyMember, PolicyNode};
    use chain_tx::wallet_rules::WalletPolicy;
    const X: B32 = [0xa8; 32];
    const S: B32 = [0x65; 32];
    let a = Wallet::from_seed(b"take-back describe a");
    let b = Wallet::from_seed(b"take-back describe b");
    let c = Wallet::from_seed(b"take-back describe c");
    let mut s = state();
    identity(&mut s, &X, &[c.address(), a.address(), b.address()], "");
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let mut money = both();
    money.push(PolicyNode::new(node::DELAY, vec![], 48u32.to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![2, 3], vec![]));
    let members = vec![key(&a.address()), key(&b.address())];
    let pol = Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, both())]);
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    // O, no member, has rules of its own: one key, K.
    let o = Wallet::from_seed(b"take-back describe o");
    let k = [0x5c; 20];
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let wp = WalletPolicy::from_rules(vec![key(&k)], vec![(class::MONEY, one()), (class::POLICY, one())], 0, 7);
    chain_exec::wallet::put(&mut s, &o.address(), &WalletRecord::first(wp), false).unwrap();
    let now = take_back_views(&s).made_ms;
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, now).unwrap().unwrap()).unwrap();
    let pay = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1_000,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x59; 20]),
        memo: ZERO32,
    };
    let action = Action::Transfer(pay.clone());
    let id = [0x73; 32];
    // A's take-back entry, member 0: its bit clear, mark 0, no ApprovalKeys.
    let p = Proposal2 {
        account: S,
        rule_version: 15,
        op_type: PAIR_TRANSFER.0,
        op_version: PAIR_TRANSFER.1,
        action_hash: action.hash().unwrap(),
        action: action.encode().unwrap(),
        class: 1,
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 7 * 86_400_000,
        status: Proposal::OPEN,
        member_bits: 0,
        marks: vec![MemberMark { member: 0, mark: 0 }],
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    // The same proposal past its expiresMs, with A's take-back entry too.
    let closed_id = [0x74; 32];
    let gone = Proposal2 { created_ms: now - 3_000, expires_ms: now - 1_000, ..p.clone() };
    pax::put(&mut s, &closed_id, &gone).unwrap();
    // And made under rules no longer in force, A's entry there too.
    let moved_id = [0x75; 32];
    let moved = Proposal2 { policy_hash: [0x99; 32], ..p.clone() };
    pax::put(&mut s, &moved_id, &moved).unwrap();
    let terms = ProposalCreate { account: S, expires_at: p.expires_ms, op_type: p.op_type, action: pay.clone() };
    let digest = approve_digest(&NID, &id, &terms);
    let [sig_a, sig_b, sig_o, sig_c] = [&a, &b, &o, &c].map(|w| w.sign(&digest));
    let sig_moved = a.sign(&approve_digest(&NID, &moved_id, &terms));
    let terms_gone =
        ProposalCreate { account: S, expires_at: gone.expires_ms, op_type: p.op_type, action: pay.clone() };
    let sig_gone = a.sign(&approve_digest(&NID, &closed_id, &terms_gone));
    let body3 = json!({
        "proposalId": h32(&id),
        "account": h32(&S),
        "opType": PAIR_TRANSFER.0,
        "opVersion": PAIR_TRANSFER.1,
        "action": {
            "assetId": h32(&pay.asset_id),
            "amount": "1000",
            "recipientKind": 2,
            "recipient": h32(&pay.recipient),
            "memo": h32(&pay.memo),
        },
        "expiresAt": p.expires_ms,
        "act": ACT_APPROVE,
    });
    for (name, views, sticks) in [("take-back", take_back_views(&s), true), ("rv15", pa_views(&s), false)] {
        let hub = Hub::open(&dir(&format!("proposal-actions-describe-{name}"))).unwrap();
        hub.set_views(views);
        let draft = |op_version: u64, principal: Option<&B32>, signer: &Wallet, body: J| {
            let mut r = json!({
                "opType": code::PROPOSAL_APPROVE,
                "opVersion": op_version,
                "signer": h(&signer.address()),
                "validForMs": 3_600_000u64,
                "body": body,
            });
            if let Some(x) = principal {
                r["principal"] = json!(h32(x));
            }
            let r = post(&hub, "/v1/draft", &r);
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            r.json()["data"]["unsigned"].clone()
        };
        let describe = |unsigned: J| {
            let r = post(&hub, "/v1/describe", &json!({ "unsigned": unsigned, "signatures": [] }));
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            r.json()["data"]["effect"].clone()
        };
        let bearer = |pid: &B32, sigs: &[&[u8; 65]]| {
            let approvals: Vec<String> = sigs.iter().map(|x| h(&x[..])).collect();
            describe(draft(1, Some(&X), &c, json!({ "proposalId": h32(pid), "approvals": approvals })))
        };
        let back = |x: bool| if sticks { json!(x) } else { J::Null };
        let want = |entry: u32| if sticks { json!((2 << 16) | entry) } else { J::Null };
        // A's bearer approval alone, then behind B's: refused at its entry
        // where the take-back sticks.
        let e = bearer(&id, &[&sig_a]);
        assert_eq!(e["approvers"][0]["takenBack"], back(true), "{name}: {e}");
        assert_eq!(e["fails"]["detail"], want(1), "{name}: {e}");
        let e = bearer(&id, &[&sig_b, &sig_a]);
        assert_eq!(
            (e["approvers"][0]["takenBack"].clone(), e["approvers"][1]["takenBack"].clone()),
            (back(false), back(true)),
            "{name}: {e}"
        );
        assert_eq!(e["fails"]["detail"], want(2), "{name}: {e}");
        if sticks {
            assert_eq!(e["fails"]["name"], json!("PROPOSAL_APPROVAL_INVALID"));
        }
        assert_eq!(bearer(&id, &[&sig_b])["fails"], J::Null, "{name}: B's alone");
        // The first refusal stands: O's own record at entry 1 before A's
        // take-back at entry 2, and a closed proposal's 0x2208 before A's
        // entry.
        let e = bearer(&id, &[&sig_o, &sig_a]);
        assert_eq!(
            (e["approvers"][0]["ownRules"].clone(), e["approvers"][1]["takenBack"].clone()),
            (json!(true), back(true)),
            "{name}: {e}"
        );
        assert_eq!(e["fails"]["detail"], json!((2 << 16) | 1), "{name}: {e}");
        let e = bearer(&closed_id, &[&sig_gone]);
        assert_eq!(e["fails"]["name"], json!("PROPOSAL_CLOSED"), "{name}: {e}");
        assert_eq!(e["fails"]["detail"], json!(1 << 16), "{name}: {e}");
        // A closed proposal's entries say nothing: past its expiresMs, or
        // made under rules no longer in force.
        assert_eq!(e["approvers"][0]["takenBack"], J::Null, "{name}: {e}");
        let e = bearer(&moved_id, &[&sig_moved]);
        assert_eq!(
            (e["closedWhy"].clone(), e["fails"]["name"].clone(), e["approvers"][0]["takenBack"].clone()),
            (json!("rulesChanged"), json!("PROPOSAL_CLOSED"), J::Null),
            "{name}: {e}"
        );
        // C, X's wallet and no member, is not taken back.
        let e = bearer(&id, &[&sig_c]);
        assert_eq!(
            (e["approvers"][0]["member"].clone(), e["approvers"][0]["takenBack"].clone()),
            (json!(false), back(false)),
            "{name}: {e}"
        );
        // A's own APPROVE at opVersion 3: its entry says so, nothing refused.
        let e = describe(draft(3, None, &a, body3.clone()));
        assert_eq!(
            (e["member"].clone(), e["approved"].clone(), e["takenBack"].clone()),
            (json!(0), json!(false), back(true)),
            "{name}: {e}"
        );
        assert_eq!(e["fails"], J::Null, "{name}: {e}");
    }
}

/// Rule version 19 (proposed), the approvals' gate open
/// (`approvals::rule_version_19`). A contract wallet's delegate runs over
/// the table's rows: row 15's proposal actions, rule version 17's take-back
/// that sticks, and identity policies in force. The assert holds that
/// proposal actions run there, the take-back with them, and that the
/// delegate signs.
fn delegate_rules() -> Rules {
    use chain_tx::wallet_delegates as wd;
    let r = super::approvals::rule_version_19(0);
    assert!(r.proposal_actions() && r.wallet_cosign_open() && wd::signs(&r), "rule version 19's proposal actions");
    r
}

/// Rule set `r` at every slot.
fn views_under(s: &State, r: &Rules) -> Views {
    let mut v = views_of(s, None);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| r.clone());
    v.schedule = Arc::new(sched);
    v
}

/// A contract wallet's member approval (rule version 19, proposed) on
/// `/v1/proposal/{id}` and in `/v1/describe` of its PROPOSAL_APPROVE at
/// opVersion 3. W is member 1 of S and has no rules of its own. Its
/// approval counts as an execution decides it
/// (`proposal_actions::bit_counts`). By its delegate in its first term it
/// counts, and not once W has named its delegate again. By its own
/// approval it counts whoever the delegate is, and not while the Ethereum
/// input is frozen. Under rule version 15 no record of W's gives either
/// mark, so neither counts.
#[test]
fn a_contract_wallets_approval_counts_as_an_execution_decides() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{MemberMark, Proposal, Proposal2};
    use chain_exec::wallet_delegates::write_record;
    use chain_tx::ops::{Op, PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{self as pa, Action, ProposalApprove3, ACT_APPROVE, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S: B32 = [0x66; 32];
    let k = Wallet::from_seed(b"contract wallet counts k");
    let w = Wallet::from_seed(b"contract wallet counts w");
    let d = [0x21; 20];
    let mut s = state();
    let key = |x: &[u8; 20]| PolicyMember { kind: 1, id: address_word(x) };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let members = vec![key(&k.address()), key(&w.address())];
    shared_with(&mut s, &S, Policy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both())]));
    write_record(&mut s, &w.address(), d, T0).unwrap();
    let rules = delegate_rules();
    let now = views_under(&s, &rules).made_ms;
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, now).unwrap().unwrap()).unwrap();
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let id = [0x76; 32];
    let p = Proposal2 {
        account: S,
        creator: address_word(&k.address()),
        rule_version: rules.version,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: class::POLICY,
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 7 * 86_400_000,
        status: Proposal::OPEN,
        member_bits: 0b10,
        ..Proposal2::default()
    };
    let approve = Op::ProposalApprove3(Box::new(ProposalApprove3 {
        proposal_id: id,
        account: S,
        action: stop.clone(),
        expires_at: p.expires_ms,
        act: ACT_APPROVE,
    }));
    // W's bit as the proposal's page and W's describe say it, on `s` with
    // W's entry `mark` under rule set `r`.
    let counts = |s: &mut State, r: &Rules, mark: MemberMark| {
        pax::put(s, &id, &Proposal2 { marks: vec![mark], ..p.clone() }).unwrap();
        let page = super::super::proposals::proposal(s, r, &NID, &id, now).unwrap();
        let (e, _) = describe_op(&views_under(s, r), &approve, &w).unwrap();
        let effect = &e["effect"];
        assert_eq!((effect["member"].clone(), effect["approved"].clone()), (json!(1), json!(true)), "{effect}");
        (page["members"][1]["counts"].clone(), effect["counts"].clone())
    };
    let by_delegate = MemberMark { member: 1, mark: 1 };
    let own = MemberMark { member: 1 | pa::BY_APPROVAL_FLAG, mark: 24_000_032 };
    let yes = (json!(true), json!(true));
    let no = (json!(false), json!(false));
    assert_eq!(counts(&mut s, &rules, by_delegate), yes, "D's, in its term");
    assert_eq!(counts(&mut s, &rules, own), yes, "W's own");
    let frozen = Rules { eth_input_frozen: 1, ..rules.clone() };
    assert_eq!(counts(&mut s, &frozen, own), no, "W's own, the input frozen");
    let rv15 = Rules::proposal_actions_preview(NID);
    assert_eq!(counts(&mut s, &rv15, by_delegate), no, "D's, rule version 15");
    assert_eq!(counts(&mut s, &rv15, own), no, "W's own, rule version 15");
    write_record(&mut s, &w.address(), d, T0).unwrap();
    assert_eq!(counts(&mut s, &rules, by_delegate), no, "D's, named again");
    assert_eq!(counts(&mut s, &rules, own), yes, "W's own, D named again");
}

/// A stop proposal's action through `/v1/proposal/{id}` and its shared
/// account's list is its whole body, the one a member's approval carries:
/// a kind 3 stop names the proposal it stops, a kind 2 stop zero; the row's
/// action is the page's.
#[test]
fn a_stop_proposals_action_carries_its_proposal_id() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{Principal, Proposal, Proposal2};
    use chain_tx::ops::{PolicyCancel, CANCEL_PROPOSAL, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{Action, PAIR_POLICY_CANCEL};
    let mut s = state();
    let shared = [0x5b; 32];
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&shared), &pr).unwrap();
    let rules = Rules::proposal_actions_preview(NID);
    let stopped = [0x7e; 32];
    let stops = [
        ([0x78; 32], PolicyCancel { kind: CANCEL_PROPOSAL, proposal_id: stopped }),
        ([0x79; 32], PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 }),
    ];
    for (id, c) in &stops {
        let a = Action::PolicyCancel(c.clone());
        let p = Proposal2 {
            account: shared,
            op_type: PAIR_POLICY_CANCEL.0,
            op_version: PAIR_POLICY_CANCEL.1,
            action_hash: a.hash().unwrap(),
            action: a.encode().unwrap(),
            class: 2,
            status: Proposal::OPEN,
            expires_ms: T0 + 86_400_000,
            ..Proposal2::default()
        };
        pax::put(&mut s, id, &p).unwrap();
    }
    let list = super::super::proposals::of_account(&s, &rules, &shared, T0).unwrap();
    let rows = list.as_array().unwrap();
    for (id, c) in &stops {
        let page = super::super::proposals::proposal(&s, &rules, &NID, id, T0).unwrap();
        let want = json!({ "kind": c.kind, "proposalId": h32(&c.proposal_id) });
        assert_eq!(page["action"], want, "{page}");
        let row = rows.iter().find(|r| r["proposalId"] == json!(h32(id))).unwrap();
        assert_eq!(row["action"], page["action"], "the row's stop is the page's");
    }
}

/// A shared account whose rules record can't be read: the reads of its
/// schemaVersion 2 proposal answer 422 `unreadable_rules`, never a 500, as
/// a schemaVersion 1 proposal's read does (`wallets::read_error`): the
/// proposal's page, and the description of a member approval of it
/// (PROPOSAL_APPROVE opVersion 3).
#[test]
fn a_shared_accounts_unreadable_rules_answer_422_on_its_proposal() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{Principal, Proposal, Proposal2};
    use chain_exec::wallet::{self, WalletRecord};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{Op, PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{Action, ProposalApprove3, ACT_APPROVE, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, PolicyMember, PolicyNode};
    use chain_tx::wallet_rules::WalletPolicy;
    const S: B32 = [0x5d; 32];
    let a = Wallet::from_seed(b"proposal actions unreadable a");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    // A wallet's own record, schemaVersion 2, at S's AccountPolicy key: no
    // shared account's reader can take it.
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let wp = WalletPolicy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())], 0, 7);
    let mut scratch = State::new();
    wallet::put(&mut scratch, &a.address(), &WalletRecord::first(wp), false).unwrap();
    let v2 = scratch.get(&wallet::key(&a.address())).unwrap().unwrap();
    s.set(&keys::account_policy(&S), v2).unwrap();
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let id = [0x7a; 32];
    let p = Proposal2 {
        account: S,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    let hub = Hub::open(&dir("proposal-actions-unreadable")).unwrap();
    hub.set_views(pa_views(&s));
    let said = |r: &Response| (r.status, r.json()["error"]["code"].clone());
    let r = get(&hub, &format!("/v1/proposal/{}?at=head", h32(&id)));
    assert_eq!(said(&r), (422, json!("unreadable_rules")), "{}", String::from_utf8_lossy(&r.body));
    let e = p.expires_ms;
    let o = ProposalApprove3 { proposal_id: id, account: S, action: stop, expires_at: e, act: ACT_APPROVE };
    let op = Op::ProposalApprove3(Box::new(o));
    let header = TxHeader {
        rule_version: Rules::proposal_actions_preview(NID).version,
        key_type: 1,
        key_id: address_word(&a.address()),
        not_before: T0,
        expires_at: T0 + 3_600_000,
        fee_mode: 3,
        max_fee: 1,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let r = post(&hub, "/v1/describe", &json!({ "unsigned": h(&tx.unsigned_bytes().unwrap()), "signatures": [] }));
    assert_eq!(said(&r), (422, json!("unreadable_rules")), "{}", String::from_utf8_lossy(&r.body));
}

/// A member's wallet record that can't be read, met by the mark read of a
/// proposal's page (rule version 15, "The mark"): `GET /v1/proposal`
/// answers 422 `inadmissible` naming 0x0219 WALLET_POLICY_UNREADABLE, the
/// block's refusal (`draft::wallet_read_error`), never a 500, the record cut
/// short or past 4,020 bytes alike; readable, the member's approval counts.
/// (The describe of an approval reads the signer's own record, its step 8
/// read, before its mark, so that read answers first.)
#[test]
fn a_members_unreadable_record_answers_422_on_the_proposal() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, MemberMark, Principal, Proposal, Proposal2};
    use chain_exec::wallet::{self, WalletRecord};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::ops::{PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{Action, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    use chain_tx::wallet_rules::WalletPolicy;
    const S: B32 = [0x5e; 32];
    let a = Wallet::from_seed(b"proposal actions member a");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let rules = Policy::from_rules(key.clone(), vec![(class::MONEY, one()), (class::POLICY, one())]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: rules, pending: None, seq: 0 }).unwrap();
    let wp = WalletPolicy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())], 0, 7);
    wallet::put(&mut s, &a.address(), &WalletRecord::first(wp), false).unwrap();
    let in_force = chain_exec::policy::in_force(&s, &S, T0).unwrap().unwrap();
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let id = [0x7b; 32];
    // A's approval, its mark 1 (`seq` 0).
    let p = Proposal2 {
        account: S,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        policy_hash: chain_exec::policy::hash(&in_force).unwrap(),
        member_bits: 1,
        marks: vec![MemberMark { member: 0, mark: 1 }],
        ..Proposal2::default()
    };
    pax::put(&mut s, &id, &p).unwrap();
    let hub = Hub::open(&dir("proposal-actions-member-unreadable")).unwrap();
    let path = format!("/v1/proposal/{}?at=head", h32(&id));
    hub.set_views(pa_views(&s));
    let r = get(&hub, &path);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["members"][0]["counts"], json!(true), "{}", String::from_utf8_lossy(&r.body));
    let whole = s.get(&wallet::key(&a.address())).unwrap().unwrap();
    let mut long = whole.clone();
    long.resize(4_021, 0);
    for bad in [whole[..whole.len() - 1].to_vec(), long] {
        s.set(&wallet::key(&a.address()), bad).unwrap();
        hub.set_views(pa_views(&s));
        let r = get(&hub, &path);
        let body = String::from_utf8_lossy(&r.body).into_owned();
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (422, json!("inadmissible")), "{body}");
        let said = r.json()["error"]["message"].as_str().unwrap_or_default().to_owned();
        assert!(said.starts_with("0x0219 WALLET_POLICY_UNREADABLE, detail 0"), "{body}");
    }
}

/// A shared account's record that decodes but is past 4,022 bytes (1.9's
/// bound, as rule version 15's handlers read S, `s_in_force`): the page of
/// its open schemaVersion 2 proposal answers 422 `unreadable_rules`, where
/// the handlers fail 0x1002, never "actionNotRun" or "rulesChanged"; an
/// expired one says so first, as the handlers' 0x2208 comes first. At
/// exactly 4,022 bytes the proposal takes approvals.
#[test]
fn a_shared_accounts_record_past_its_bound_answers_422_on_its_proposal() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{Principal, Proposal, Proposal2};
    use chain_state::state::StateWrite;
    use chain_tx::ops::{PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{Action, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S: B32 = [0x5f; 32];
    let a = Wallet::from_seed(b"proposal actions long S member");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let rules = Policy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())]);
    // S's record at `n` bytes: a recovery that never comes due, its policy's
    // nodes as long as it takes; the policy in force, and its hash, S's.
    let at = |n: usize| s_value_at(&S, &rules, n);
    s.set(&keys::account_policy(&S), at(4_022)).unwrap();
    let in_force = chain_exec::policy::in_force(&s, &S, T0).unwrap().unwrap();
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let open = Proposal2 {
        account: S,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        policy_hash: chain_exec::policy::hash(&in_force).unwrap(),
        ..Proposal2::default()
    };
    let (id, gone) = ([0x7c; 32], [0x7d; 32]);
    pax::put(&mut s, &id, &open).unwrap();
    pax::put(&mut s, &gone, &Proposal2 { expires_ms: T0, ..open.clone() }).unwrap();
    let hub = Hub::open(&dir("proposal-actions-long-s")).unwrap();
    let page = |s: &State, id: &B32| {
        hub.set_views(pa_views(s));
        let r = get(&hub, &format!("/v1/proposal/{}?at=head", h32(id)));
        let body = String::from_utf8_lossy(&r.body).into_owned();
        let j = r.json();
        (r.status, j, body)
    };
    let (status, j, body) = page(&s, &id);
    assert_eq!((status, j["data"]["takesApprovals"].clone()), (200, json!(true)), "4,022 bytes: {body}");
    s.set(&keys::account_policy(&S), at(4_023)).unwrap();
    let (status, j, body) = page(&s, &id);
    assert_eq!((status, j["error"]["code"].clone()), (422, json!("unreadable_rules")), "4,023 bytes: {body}");
    let (status, j, body) = page(&s, &gone);
    assert_eq!((status, j["data"]["closedWhy"].clone()), (200, json!("expired")), "expired first: {body}");
    // S's record that doesn't decode: the open proposal answers 422; the
    // expired one says so first, on its page and in the describe of an
    // approval of it, as the handlers' 0x2208 comes before 0x1002.
    let whole = at(4_022);
    s.set(&keys::account_policy(&S), whole[..whole.len() - 1].to_vec()).unwrap();
    let (status, j, body) = page(&s, &id);
    assert_eq!((status, j["error"]["code"].clone()), (422, json!("unreadable_rules")), "cut short: {body}");
    let (status, j, body) = page(&s, &gone);
    assert_eq!((status, j["data"]["closedWhy"].clone()), (200, json!("expired")), "cut short, expired: {body}");
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::Op;
    use chain_tx::proposal_actions::{ProposalApprove3, ACT_APPROVE};
    let o = ProposalApprove3 { proposal_id: gone, account: S, action: stop, expires_at: T0, act: ACT_APPROVE };
    let op = Op::ProposalApprove3(Box::new(o));
    let header = TxHeader {
        rule_version: Rules::proposal_actions_preview(NID).version,
        key_type: 1,
        key_id: address_word(&a.address()),
        not_before: T0,
        expires_at: T0 + 3_600_000,
        fee_mode: 3,
        max_fee: 1,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let r = post(&hub, "/v1/describe", &json!({ "unsigned": h(&tx.unsigned_bytes().unwrap()), "signatures": [] }));
    let body = String::from_utf8_lossy(&r.body).into_owned();
    let said = (r.status, r.json()["data"]["effect"]["closedWhy"].clone());
    assert_eq!(said, (200, json!("expired")), "the describe, cut short, expired: {body}");
}

/// Shared account `account`'s record with `rules` in force as a value of
/// exactly `n` bytes that still decodes: a recovery that never comes due,
/// its policy's nodes as long as it takes. The policy in force, and its
/// hash, stay `rules`'.
fn s_value_at(account: &B32, rules: &chain_tx::shared::Policy, n: usize) -> Vec<u8> {
    use chain_exec::typed::{AccountPolicy, PendingPolicy};
    use chain_state::state::StateView;
    use chain_tx::shared::{class, node, PolicyNode};
    let with = |args: &[usize]| {
        let mut waiting = rules.clone();
        waiting.nodes.extend(args.iter().map(|&len| PolicyNode {
            class: class::RECOVERY,
            op: node::MEMBER,
            inputs: vec![],
            arg: vec![0; len],
        }));
        let pending = PendingPolicy { kind: PendingPolicy::RECOVERY, policy: waiting, applies_at_ms: u64::MAX };
        let rec = AccountPolicy { policy: rules.clone(), pending: Some(pending), seq: 0 };
        let mut scratch = State::new();
        chain_exec::policy::put(&mut scratch, account, &rec).unwrap();
        scratch.get(&keys::account_policy(account)).unwrap().unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let x = left.min(64);
            left -= x;
            x
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n);
    bytes
}

/// The table's rows through rule version `last`, each with its entry, as a
/// chain runs them.
fn rules_through(last: u32) -> Rules {
    let mut r = Rules::v1(NID);
    for v in 1..=last {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(p) = chain_tx::versions::entry_params(v) {
            r.apply_params(&p).unwrap();
        }
    }
    r
}

/// The account's list reads S once, as the handlers read it (`s_read`).
/// Before rule version 15 (the table's rows through 14, their entries
/// applied, with the strict reading of rule version 12): a schemaVersion 1
/// payment row takes approvals while S's record reads; cut short, or at
/// 4,023 bytes though it decodes, the list still answers, the row with no
/// policy hash, "rulesChanged". At rule version 11, before the strict reading, S's
/// record at 4,023 bytes that decodes is S's, as that rule version's
/// handlers read it: the row's hash matches, and it takes approvals. At
/// rule version 15: S's record cut short, an expired
/// schemaVersion 2 row says "expired"; with an open one too the list
/// answers 422 `unreadable_rules`, where the handlers fail 0x1002.
#[test]
fn the_accounts_list_reads_s_as_the_handlers_do() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, Principal, Proposal, Proposal2};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::ops::{BalanceTransfer, PolicyCancel, CANCEL_RECOVERY, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S: B32 = [0x61; 32];
    let a = Wallet::from_seed(b"proposal actions list member");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let rules = Policy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: rules.clone(), pending: None, seq: 0 }).unwrap();
    let whole = s.get(&keys::account_policy(&S)).unwrap().unwrap();
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, T0).unwrap().unwrap()).unwrap();
    let list = |s: &State, rules: &Rules| super::super::proposals::of_account(s, rules, &S, T0 + 1);
    let set_s = |s: &mut State, v: Vec<u8>| s.set(&keys::account_policy(&S), v).unwrap();
    // Before rule version 15.
    let before = rules_through(chain_tx::proposal_actions::RULE_VERSION - 1);
    assert!(before.wallet_record_strict && !before.proposal_actions());
    let eleven = rules_through(11);
    assert!(eleven.version == 11 && !eleven.wallet_record_strict && eleven.proposals());
    let pay = BalanceTransfer {
        asset_id: before.currency_asset,
        amount: 1_000,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: ZERO32,
    };
    let v1 = Proposal {
        account: S,
        rule_version: before.version,
        op_type: chain_tx::ops::code::BALANCE_TRANSFER,
        action: pay,
        policy_hash: hash,
        created_ms: T0,
        expires_ms: T0 + 86_400_000,
        status: Proposal::OPEN,
        ..Proposal::default()
    };
    typed::put(&mut s, &keys::proposal(&[0x81; 32]), &v1).unwrap();
    let row = |j: &J| (j[0]["takesApprovals"].clone(), j[0]["closedWhy"].clone());
    assert_eq!(row(&list(&s, &before).unwrap()), (json!(true), J::Null), "S's record reads");
    set_s(&mut s, whole[..whole.len() - 1].to_vec());
    assert_eq!(row(&list(&s, &before).unwrap()), (json!(false), json!("rulesChanged")), "S cut short");
    set_s(&mut s, s_value_at(&S, &rules, 4_023));
    assert_eq!(row(&list(&s, &before).unwrap()), (json!(false), json!("rulesChanged")), "S at 4,023 bytes");
    let at_eleven = row(&list(&s, &eleven).unwrap());
    assert_eq!(at_eleven, (json!(true), J::Null), "rule version 11, S at 4,023 bytes, decoding");
    s.delete(&keys::proposal(&[0x81; 32])).unwrap();
    // At rule version 15, S's record cut short.
    let now = Rules::proposal_actions_preview(NID);
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let v2 = Proposal2 {
        account: S,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        status: Proposal::OPEN,
        expires_ms: T0,
        policy_hash: hash,
        ..Proposal2::default()
    };
    pax::put(&mut s, &[0x82; 32], &v2).unwrap();
    set_s(&mut s, whole[..whole.len() - 1].to_vec());
    assert_eq!(list(&s, &now).unwrap()[0]["closedWhy"], json!("expired"), "expired first");
    pax::put(&mut s, &[0x83; 32], &Proposal2 { expires_ms: T0 + 86_400_000, ..v2 }).unwrap();
    let e = list(&s, &now).unwrap_err();
    assert_eq!((e.status, e.code), (422, "unreadable_rules"), "the open one");
}

/// A schemaVersion 2 proposal open but for its action, a payment its
/// rules in force no longer let run (a recipient kind no rule set lists):
/// "actionNotRun" while S's record reads and hashes to its `policyHash`,
/// "rulesChanged" once S's policy changes, and "actionNotRun" when S's
/// record can't be read, which has no policy to have changed.
#[test]
fn an_action_not_run_says_so_when_s_cant_be_read() {
    use chain_exec::typed::{AccountPolicy, Principal, Proposal, Proposal2};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::ops::BalanceTransfer;
    use chain_tx::proposal_actions::{Action, PAIR_TRANSFER};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S: B32 = [0x62; 32];
    let a = Wallet::from_seed(b"proposal actions action not run member");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let rules = Policy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: rules.clone(), pending: None, seq: 0 }).unwrap();
    let whole = s.get(&keys::account_policy(&S)).unwrap().unwrap();
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, T0).unwrap().unwrap()).unwrap();
    let now = Rules::proposal_actions_preview(NID);
    let pay = Action::Transfer(BalanceTransfer {
        asset_id: now.currency_asset,
        amount: 250,
        recipient_kind: 9,
        recipient: address_word(&[0x5e; 20]),
        memo: ZERO32,
    });
    let p = Proposal2 {
        account: S,
        op_type: PAIR_TRANSFER.0,
        op_version: PAIR_TRANSFER.1,
        action_hash: pay.hash().unwrap(),
        action: pay.encode().unwrap(),
        class: 1,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        policy_hash: hash,
        ..Proposal2::default()
    };
    let why = |s: &State| super::super::proposals::closed_why_v2(s, &now, &p, T0 + 1).unwrap().0;
    assert_eq!(why(&s), Some("actionNotRun"), "S reads");
    let changed = AccountPolicy { policy: rules, pending: None, seq: 1 };
    chain_exec::policy::put(&mut s, &S, &changed).unwrap();
    assert_eq!(why(&s), Some("rulesChanged"), "S's policy changed");
    s.set(&keys::account_policy(&S), whole[..whole.len() - 1].to_vec()).unwrap();
    assert_eq!(why(&s), Some("actionNotRun"), "S's record can't be read");
}

/// `closed_why_v2` reads S strictly whatever rule set it is handed, as the
/// schemaVersion 2 handlers do, which run only from rule version 15: S's
/// record at 4,022 bytes is read and the open proposal takes approvals; at
/// 4,023 bytes, though it decodes, it is no policy and the proposal answers
/// 422 `unreadable_rules`, under rule version 11's rules as under rule
/// version 15's.
#[test]
fn a_schema_version_2_proposal_reads_s_strictly_whatever_the_rules() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{AccountPolicy, Principal, Proposal, Proposal2};
    use chain_state::state::StateWrite;
    use chain_tx::ops::{PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{Action, PAIR_POLICY_CANCEL};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S: B32 = [0x63; 32];
    let a = Wallet::from_seed(b"proposal actions strict S member");
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let key = vec![PolicyMember { kind: 1, id: address_word(&a.address()) }];
    let rules = Policy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: rules.clone(), pending: None, seq: 0 }).unwrap();
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S, T0).unwrap().unwrap()).unwrap();
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let p = Proposal2 {
        account: S,
        op_type: PAIR_POLICY_CANCEL.0,
        op_version: PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        status: Proposal::OPEN,
        expires_ms: T0 + 86_400_000,
        policy_hash: hash,
        ..Proposal2::default()
    };
    pax::put(&mut s, &[0x84; 32], &p).unwrap();
    let eleven = rules_through(11);
    assert!(!eleven.wallet_record_strict);
    let fifteen = Rules::proposal_actions_preview(NID);
    let takes = |s: &State, r: &Rules| super::super::proposals::closed_why_v2(s, r, &p, T0 + 1);
    s.set(&keys::account_policy(&S), s_value_at(&S, &rules, 4_022)).unwrap();
    for r in [&eleven, &fifteen] {
        let (closed, pol, _) = takes(&s, r).unwrap();
        assert_eq!((closed, pol.is_some()), (None, true), "4,022 bytes, rule version {}", r.version);
    }
    s.set(&keys::account_policy(&S), s_value_at(&S, &rules, 4_023)).unwrap();
    for r in [&eleven, &fifteen] {
        let e = takes(&s, r).unwrap_err();
        assert_eq!((e.status, e.code), (422, "unreadable_rules"), "4,023 bytes, rule version {}", r.version);
    }
}

/// A draft of a shared account's own transaction reads its members' wallet
/// records as step 9 does, strictly and in the policy's order (chain-exec
/// `signer::member_wallets`, as `check_shared` reads them before the
/// meter's own pass): member A's record that can't be read is named, 0x0219,
/// though member B's is 4,021 bytes, which refuses alone 0x1009, header
/// field 14, once A's reads again.
#[test]
fn a_shared_accounts_draft_names_its_first_member_record_that_cant_be_read() {
    use chain_exec::typed::{AccountPolicy, PendingPolicy, Principal};
    use chain_exec::wallet::{self, WalletPending, WalletRecord};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
    use chain_tx::wallet_rules::{WalletPolicy, SOLO_STOP_NONE};
    const S: B32 = [0x66; 32];
    let [a, b, c] = [b"draft member a", b"draft member b", b"draft member c"].map(|x| Wallet::from_seed(x));
    let mut s = state();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let ws = [a.address(), b.address(), c.address()];
    let members: Vec<PolicyMember> =
        ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let two = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
    let rules = Policy::from_rules(members, vec![(class::MONEY, two()), (class::POLICY, two())]);
    chain_exec::policy::put(&mut s, &S, &AccountPolicy { policy: rules, pending: None, seq: 0 }).unwrap();
    // A and B with wallet rules of their own; C plain.
    let own = |w: &[u8; 20]| {
        let one = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
        let key = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }];
        WalletRecord::first(WalletPolicy::from_rules(key, vec![(class::MONEY, one()), (class::POLICY, one())], 0, 7))
    };
    for w in [&ws[0], &ws[1]] {
        wallet::put(&mut s, w, &own(w), false).unwrap();
    }
    // B's record at 4,021 bytes, still decoding: a waiting change that
    // never comes due, its nodes as long as it takes.
    let b_rec = own(&ws[1]);
    let with = |args: &[usize]| {
        let nodes = args
            .iter()
            .map(|&len| PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![0; len] })
            .collect();
        let waiting = WalletPolicy {
            policy: Policy { version: 2, members: vec![], nodes },
            daily_limit: 0,
            recovery_delay_days: 2,
            solo_stop: SOLO_STOP_NONE,
        };
        let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy: waiting, applies_at_ms: u64::MAX };
        let long = WalletRecord { pending: Some(pending), ..b_rec.clone() };
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, long.to_fields()).unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (4_021 - bare).div_ceil(per_node + 64);
    let mut left = 4_021 - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let x = left.min(64);
            left -= x;
            x
        })
        .collect();
    let long = with(&args);
    assert_eq!(long.len(), 4_021);
    s.set(&wallet::key(&ws[1]), long).unwrap();
    // A's record cut short.
    let a_whole = s.get(&wallet::key(&ws[0])).unwrap().unwrap();
    s.set(&wallet::key(&ws[0]), a_whole[..a_whole.len() - 1].to_vec()).unwrap();
    let hub = Hub::open(&dir("proposal-actions-draft-member-order")).unwrap();
    let draft = |s: &State| {
        hub.set_views(pa_views(s));
        let body = json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&S),
            "signer": h(&c.address()),
            "body": { "assetId": h32(&Rules::proposal_actions_preview(NID).currency_asset), "amount": "1",
                      "recipientKind": 2, "recipient": h32(&address_word(&[0x5e; 20])), "memo": null },
        });
        let r = post(&hub, "/v1/draft", &body);
        let said = r.json()["error"]["message"].as_str().unwrap_or_default().to_string();
        (r.status, r.json()["error"]["code"].clone(), said, String::from_utf8_lossy(&r.body).into_owned())
    };
    let (status, code, said, body) = draft(&s);
    assert_eq!((status, code), (422, json!("inadmissible")), "{body}");
    assert!(said.starts_with("0x0219 WALLET_POLICY_UNREADABLE, detail 0"), "A first: {body}");
    // A's record reads again: B's refuses.
    s.set(&wallet::key(&ws[0]), a_whole).unwrap();
    let (status, code, said, body) = draft(&s);
    assert_eq!((status, code), (422, json!("inadmissible")), "{body}");
    assert!(said.starts_with("0x1009 WORK_EXHAUSTED"), "then B: {body}");
}

// ------------------------------------------------ /v1/describe of CREATE 2 and EXECUTE 3

const S1: B32 = [0x61; 32];
const S2: B32 = [0x62; 32];

/// The members' rule "all of members 0 to n - 1".
fn all_of(n: u8) -> Vec<chain_tx::shared::PolicyNode> {
    use chain_tx::shared::{node, PolicyNode};
    let mut v: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
    v.push(PolicyNode::new(node::ALL, (0..n).collect(), vec![]));
    v
}

/// Shared account `id` with the policy `pol` in force.
fn shared_with(s: &mut State, id: &B32, pol: chain_tx::shared::Policy) {
    use chain_exec::typed::{AccountPolicy, Principal};
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(s, &keys::principal(id), &pr).unwrap();
    chain_exec::policy::put(s, id, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
}

/// Shared accounts of wallets `ws`: S1, whose MONEY rule is "all, then a
/// 48-hour wait" (a proposal rule) and POLICY and RECOVERY rules "all";
/// and S2, whose MONEY rule is "all" with no wait and which has no
/// RECOVERY rule. S1's policy in force.
fn proposal_accounts(s: &mut State, ws: &[&Wallet]) -> chain_tx::shared::Policy {
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    let n = ws.len() as u8;
    let members = || ws.iter().map(|w| PolicyMember { kind: 1, id: address_word(&w.address()) }).collect::<Vec<_>>();
    let mut money = all_of(n);
    money.push(PolicyNode::new(node::DELAY, vec![], 48u32.to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![n, n + 1], vec![]));
    let rules = vec![(class::MONEY, money), (class::POLICY, all_of(n)), (class::RECOVERY, all_of(n))];
    let s1 = Policy::from_rules(members(), rules);
    shared_with(s, &S1, s1.clone());
    shared_with(s, &S2, Policy::from_rules(members(), vec![(class::MONEY, all_of(n)), (class::POLICY, all_of(n))]));
    s1
}

/// `describe` of `op` as wallet `a` signs it at principal zero, with no
/// signature yet: the answer and the txId, or the error's status and code.
fn describe_op(views: &Views, op: &chain_tx::ops::Op, a: &Wallet) -> Result<(J, B32), (u16, &'static str)> {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    let header = TxHeader {
        rule_version: Rules::proposal_actions_preview(NID).version,
        key_type: 1,
        key_id: address_word(&a.address()),
        not_before: T0,
        expires_at: T0 + 3_600_000,
        fee_mode: 3,
        max_fee: 1,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let req = json!({ "unsigned": h(&tx.unsigned_bytes().unwrap()), "signatures": [] });
    let d = super::super::policy::describe(views, req.as_object().unwrap(), None).map_err(|e| (e.status, e.code))?;
    Ok((d, tx.tx_id().unwrap()))
}

/// A refusal's name and detail, as `effect.fails` gives them.
fn refused(e: &J) -> (J, J) {
    (e["fails"]["name"].clone(), e["fails"]["detail"].clone())
}

/// PROPOSAL_CREATE at opVersion 2 through `/v1/describe` (rule version 15,
/// proposed): for each of the four pairs, the proposal it makes, the shared
/// account, the pair in words and the action as the proposal's read shows
/// it, nothing refused; and the handler's checks 1 and 2 before anything is
/// signed: an account that isn't a shared account with a policy (0x1002,
/// field 1: no principal, an identity's, a shared account with no policy),
/// a recovery of a shared account with no RECOVERY rule (0x220D, field 3)
/// and a payment from one whose MONEY rule isn't a proposal rule (0x220A,
/// field 1). A shared account's record that can't be read answers 422
/// `unreadable_rules`.
#[test]
fn a_proposal_create2_describes_the_action_it_proposes() {
    use chain_exec::typed::{AccountPolicy, Principal};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::ops::{BalanceTransfer, Op, PolicyCancel, CANCEL_RECOVERY, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{Action, ProposalCreate2};
    use chain_tx::shared::{class, Policy, PolicyMember};
    const X: B32 = [0xa8; 32];
    const S3: B32 = [0x63; 32];
    const S4: B32 = [0x64; 32];
    let a = Wallet::from_seed(b"create2 describe a");
    let b = Wallet::from_seed(b"create2 describe b");
    let c = Wallet::from_seed(b"create2 describe c");
    let mut s = state();
    let s1 = proposal_accounts(&mut s, &[&a, &b]);
    // An identity with a policy, a shared account with none, and one whose
    // record is cut short.
    identity(&mut s, &X, &[c.address()], "");
    chain_exec::policy::put(&mut s, &X, &AccountPolicy { policy: s1.clone(), pending: None, seq: 0 }).unwrap();
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S3), &pr).unwrap();
    shared_with(&mut s, &S4, s1.clone());
    let whole = s.get(&keys::account_policy(&S4)).unwrap().unwrap();
    s.set(&keys::account_policy(&S4), whole[..whole.len() - 1].to_vec()).unwrap();
    let views = pa_views(&s);
    let expires = views.made_ms + 86_400_000;
    let pay = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 250,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: ZERO32,
    };
    let three: Vec<PolicyMember> =
        [&a, &b, &c].iter().map(|w| PolicyMember { kind: 1, id: address_word(&w.address()) }).collect();
    let new = Policy::from_rules(three, vec![(class::MONEY, all_of(3)), (class::POLICY, all_of(3))]);
    let stop = PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 };
    let create = |account: B32, action: Action| {
        Op::ProposalCreate2(Box::new(ProposalCreate2 { account, expires_at: expires, action, creator_indices: vec![] }))
    };
    let cases = [
        (
            "payment",
            Action::Transfer(pay.clone()),
            json!({
                "assetId": h32(&pay.asset_id),
                "amount": "250",
                "recipientKind": RECIPIENT_ADDRESS,
                "recipient": h32(&pay.recipient),
                "to": { "kind": "address", "address": h(&[0x5e; 20]) },
                "memo": h32(&ZERO32),
            }),
        ),
        ("changeRules", Action::PolicySet(new.clone()), super::super::policy::policy_json(&new, None)),
        ("recovery", Action::RecoveryStart(new.clone()), super::super::policy::policy_json(&new, None)),
        (
            "stopChange",
            Action::PolicyCancel(stop.clone()),
            json!({ "kind": CANCEL_RECOVERY, "proposalId": h32(&ZERO32) }),
        ),
    ];
    for (word, action, shown) in &cases {
        let (d, tx_id) = describe_op(&views, &create(S1, action.clone()), &a).unwrap();
        let e = &d["effect"];
        assert_eq!(e["kind"], json!("proposal_create2"), "{word}: {e}");
        let made = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PROPOSAL);
        assert_eq!((e["proposal"].clone(), e["account"].clone()), (json!(h32(&made)), json!(h32(&S1))), "{word}");
        let pair = action.pair();
        assert_eq!(e["pair"], json!({ "opType": pair.0, "opVersion": pair.1, "kind": word }), "{word}");
        assert_eq!(e["action"], *shown, "{word}: the action as the proposal's read shows it");
        assert_eq!((e["expiresAt"].clone(), e["fails"].clone()), (json!(expires.to_string()), J::Null), "{word}");
    }
    let said =
        |account: B32, action: Action| refused(&describe_op(&views, &create(account, action), &a).unwrap().0["effect"]);
    let none = (J::Null, J::Null);
    let not_found = (json!("NOT_FOUND"), json!(1 << 16));
    // 1. No principal, an identity's with a policy, a shared account with no
    // policy: 0x1002, field 1, whatever the pair.
    assert_eq!(said([0x01; 32], Action::Transfer(pay.clone())), not_found);
    assert_eq!(said(X, Action::PolicyCancel(stop.clone())), not_found, "an identity's account");
    assert_eq!(said(S3, Action::PolicySet(new.clone())), not_found, "a shared account with no policy");
    // 2. S2 has no RECOVERY rule, and its MONEY rule isn't a proposal rule:
    // its recovery and its payment are refused, a stop and a change aren't.
    assert_eq!(said(S2, Action::RecoveryStart(new.clone())), (json!("RULE_NOT_MET"), json!(3 << 16)));
    assert_eq!(said(S2, Action::Transfer(pay.clone())), (json!("NOT_PROPOSAL_MODE"), json!(1 << 16)));
    assert_eq!(said(S2, Action::PolicyCancel(stop.clone())), none);
    assert_eq!(said(S2, Action::PolicySet(new.clone())), none);
    // S4's record cut short: 422, never a refusal it can't be sure of.
    let r = describe_op(&views, &create(S4, Action::PolicyCancel(stop.clone())), &a);
    assert_eq!(r.err(), Some((422, "unreadable_rules")));
    // A rule change's checks 3, 5 and 6 at the next slot's start, the
    // block's time.
    let at = views.schedule.slot_start_ms(views.head.at.slot + 1).unwrap();
    let max = Rules::proposal_actions_preview(NID).max_proposal_ms;
    let change = |expires_at: u64| {
        let action = Action::PolicySet(new.clone());
        Op::ProposalCreate2(Box::new(ProposalCreate2 { account: S1, expires_at, action, creator_indices: vec![] }))
    };
    let by = |v: &Views, e: u64, w: &Wallet| refused(&describe_op(v, &change(e), w).unwrap().0["effect"]);
    // 3. Open after the block, and at most maxProposalMs ahead of it.
    assert_eq!(by(&views, at, &a), (json!("EXPIRED_AT_EXECUTION"), json!(2 << 16)));
    assert_eq!(by(&views, at + max + 1, &a), (json!("LIMIT"), json!(2 << 16)));
    assert_eq!(by(&views, at + max, &a), none, "maxProposalMs ahead, to the millisecond");
    // 5. Only S1's members create its rule changes.
    assert_eq!(by(&views, expires, &c), (json!("CREATOR_NOT_ELIGIBLE"), json!(0)));
    // 6. One of a's own open under S1's policy: a's next is refused, b's
    // isn't.
    let pol = chain_exec::policy::in_force(&s, &S1, at).unwrap().unwrap();
    let k = keys::proposal_count(&S1, &chain_exec::policy::hash(&pol).unwrap(), &address_word(&a.address()));
    typed::put(&mut s, &k, &chain_exec::typed::ProposalCount { open: 1 }).unwrap();
    let views = pa_views(&s);
    assert_eq!(by(&views, expires, &a), (json!("TOO_MANY_PROPOSALS"), json!(0)));
    assert_eq!(by(&views, expires, &b), none);
}

/// [`pa_views`] with the schedule's bounds lowered: at most `members`
/// members in a shared account's policy, and `reads` REP reads a rule.
fn pa_views_bounded(s: &State, members: usize, reads: u32) -> Views {
    let mut v = pa_views(s);
    let bounded = move |_: &Rules| {
        let mut r = Rules::proposal_actions_preview(NID);
        r.max_shared_members = members;
        r.max_rep_reads = reads;
        r
    };
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(bounded);
    v.schedule = Arc::new(sched);
    v
}

/// PROPOSAL_EXECUTE at opVersion 3 through `/v1/describe` (rule version 15,
/// proposed): for a payment, a change of rules, a recovery and a stop of
/// S1's, the proposal whose action it carries out, with its account, pair,
/// action and what an execution does now, each as the proposal's read
/// gives it; and the handler's step 1 refusals before anything is signed:
/// no such proposal (0x1002, field 1), one of schemaVersion 1 (0x2215,
/// field 1), one that takes nothing now (0x2208, field 1, before the pair)
/// and a pair other than the proposal's (0x2215, field 2). For a rule
/// change past step 1, steps 2, 4 and 5 at the block's time, each with no
/// detail: a policy past the schedule's bounds (0x2D09), S's rule not met
/// (0x220D), and the change run on S as its own handler runs it, in
/// `does`: a stop with nothing of its kind waiting (0x1002), a new member
/// who has never signed (0x2206), a looser change while a recovery waits
/// (0x220F) and a recovery while a looser change waits (0x2211). A shared
/// account's record that can't be read, its proposal open, answers 422
/// `unreadable_rules`, as the read does; a proposal's that can't be read,
/// 500 `state`. A pair the row doesn't list, which step 6 refuses, has no
/// effect, as before.
#[test]
fn a_proposal_execute3_describes_the_action_it_carries_out() {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::{PendingPolicy, Proposal, Proposal2, ProposalActionRecord};
    use chain_state::state::{StateView, StateWrite};
    use chain_tx::ops::{BalanceTransfer, Op, PolicyCancel, CANCEL_RECOVERY, RECIPIENT_ADDRESS};
    use chain_tx::proposal_actions::{self as pa, Action, Pair, ProposalExecute3};
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    const S4: B32 = [0x64; 32];
    const S5: B32 = [0x65; 32];
    let a = Wallet::from_seed(b"execute3 describe a");
    let b = Wallet::from_seed(b"execute3 describe b");
    let c = Wallet::from_seed(b"execute3 describe c");
    let mut s = state();
    let s1 = proposal_accounts(&mut s, &[&a, &b]);
    let now = pa_views(&s).made_ms;
    let hash = chain_exec::policy::hash(&chain_exec::policy::in_force(&s, &S1, now).unwrap().unwrap()).unwrap();
    let pay = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 250,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: ZERO32,
    };
    let three: Vec<PolicyMember> =
        [&a, &b, &c].iter().map(|w| PolicyMember { kind: 1, id: address_word(&w.address()) }).collect();
    let two = three[..2].to_vec();
    let new = Policy::from_rules(three, vec![(class::MONEY, all_of(3)), (class::POLICY, all_of(3))]);
    let stop = Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    // All of a and b for every class: looser than S1's rules (its MONEY
    // rule loses its wait), stricter than S5's, whose MONEY rule is any of
    // them.
    let classes = [class::MONEY, class::POLICY, class::RECOVERY];
    let plain = Policy::from_rules(two.clone(), classes.iter().map(|&k| (k, all_of(2))).collect());
    let mut any = all_of(2);
    any[2] = PolicyNode::new(node::ANY, vec![0, 1], vec![]);
    let s5 = vec![(class::MONEY, any), (class::POLICY, all_of(2)), (class::RECOVERY, all_of(2))];
    shared_with(&mut s, &S5, Policy::from_rules(two.clone(), s5));
    // A MONEY rule of one REP_COUNT node of k = 2 approvers: two reads.
    let arg = [&[0x0c; 32][..], &1u64.to_be_bytes()[..], &2u32.to_be_bytes()[..], &1u32.to_be_bytes()[..]].concat();
    let rep = PolicyNode::new(node::REP_COUNT, vec![], arg);
    let reads = Policy::from_rules(two, vec![(class::MONEY, vec![rep]), (class::POLICY, all_of(2))]);
    // `account`'s proposal `id` of `action` under the policy in force, its
    // approvals `bits`, open until `expires`; a policy's action in
    // ProposalAction, as CREATE keeps it.
    let stored = |s: &mut State, account: &B32, id: &B32, action: &Action, bits: u16, expires: u64| {
        let pair = action.pair();
        let kept = matches!(pair, pa::PAIR_POLICY_SET | pa::PAIR_RECOVERY_START);
        let held = chain_exec::policy::in_force(&*s, account, now).unwrap().unwrap();
        let p = Proposal2 {
            account: *account,
            rule_version: 15,
            op_type: pair.0,
            op_version: pair.1,
            action_hash: action.hash().unwrap(),
            action: if kept { Vec::new() } else { action.encode().unwrap() },
            class: pa::record_class(pair).unwrap(),
            policy_hash: chain_exec::policy::hash(&held).unwrap(),
            created_ms: now - 2_000,
            expires_ms: expires,
            status: Proposal::OPEN,
            member_bits: bits,
            ..Proposal2::default()
        };
        pax::put(s, id, &p).unwrap();
        if kept {
            let rec = ProposalActionRecord { action: action.encode().unwrap() };
            typed::put(s, &keys::proposal_action(id), &rec).unwrap();
        }
    };
    // The stop has both members' approvals, so S1's POLICY rule is met; but
    // no recovery waits on S1, so carrying it out is refused 0x1002. The
    // change and the recovery have none: S1's rule isn't met (0x220D).
    let none = (J::Null, J::Null);
    let not_met = (json!("RULE_NOT_MET"), json!(0));
    let cases = [
        ([0x81; 32], Action::Transfer(pay.clone()), 0, "notYet", none.clone()),
        ([0x82; 32], Action::PolicySet(new.clone()), 0, "notYet", not_met.clone()),
        ([0x83; 32], Action::RecoveryStart(new.clone()), 0, "notYet", not_met.clone()),
        ([0x84; 32], stop.clone(), 0b11, "carriesOut", (json!("NOT_FOUND"), json!(0))),
    ];
    let later = now + 7 * 86_400_000;
    for (id, action, bits, ..) in &cases {
        stored(&mut s, &S1, id, action, *bits, later);
    }
    // Rule changes with their rule met, and one past a lowered bound.
    let (unproven, looser, recover, stricter, costly) = ([0x88; 32], [0x89; 32], [0x8a; 32], [0x8b; 32], [0x8c; 32]);
    stored(&mut s, &S1, &unproven, &Action::PolicySet(new.clone()), 0b11, later);
    stored(&mut s, &S1, &looser, &Action::PolicySet(plain.clone()), 0b11, later);
    stored(&mut s, &S1, &recover, &Action::RecoveryStart(plain.clone()), 0b11, later);
    stored(&mut s, &S5, &stricter, &Action::PolicySet(plain.clone()), 0b11, later);
    stored(&mut s, &S1, &costly, &Action::PolicySet(reads), 0, later);
    let gone = [0x85; 32];
    stored(&mut s, &S1, &gone, &stop, 0b11, now);
    let old = [0x86; 32];
    let v1 = Proposal {
        account: S1,
        rule_version: 10,
        op_type: code::BALANCE_TRANSFER,
        action: pay.clone(),
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 86_400_000,
        status: Proposal::OPEN,
        ..Proposal::default()
    };
    typed::put(&mut s, &keys::proposal(&old), &v1).unwrap();
    // S4, its record cut short, with a stop open on it.
    shared_with(&mut s, &S4, s1);
    let whole = s.get(&keys::account_policy(&S4)).unwrap().unwrap();
    s.set(&keys::account_policy(&S4), whole[..whole.len() - 1].to_vec()).unwrap();
    let cut = [0x87; 32];
    let open = Proposal2 {
        account: S4,
        rule_version: 15,
        op_type: pa::PAIR_POLICY_CANCEL.0,
        op_version: pa::PAIR_POLICY_CANCEL.1,
        action_hash: stop.hash().unwrap(),
        action: stop.encode().unwrap(),
        class: 2,
        policy_hash: hash,
        created_ms: now - 2_000,
        expires_ms: now + 86_400_000,
        status: Proposal::OPEN,
        ..Proposal2::default()
    };
    pax::put(&mut s, &cut, &open).unwrap();
    let views = pa_views(&s);
    let at = views.schedule.slot_start_ms(views.head.at.slot + 1).unwrap();
    let rules = Rules::proposal_actions_preview(NID);
    let exec = |id: &B32, pair: Pair| {
        Op::ProposalExecute3(ProposalExecute3 { proposal_id: *id, op_type: pair.0, op_version: pair.1 })
    };
    let effect_in = |v: &Views, id: &B32, pair: Pair| describe_op(v, &exec(id, pair), &a).unwrap().0["effect"].clone();
    let effect = |id: &B32, pair: Pair| effect_in(&views, id, pair);
    for (id, action, _, execute, fails) in &cases {
        let e = effect(id, action.pair());
        let page = super::super::proposals::proposal(&s, &rules, &NID, id, at).unwrap();
        let what = &page["pair"]["kind"];
        assert_eq!((e["kind"].clone(), e["proposal"].clone()), (json!("proposal_execute3"), json!(h32(id))), "{e}");
        assert_eq!(e["account"], json!(h32(&S1)), "{what}");
        for k in ["pair", "action", "execute"] {
            assert_eq!(e[k], page[k], "{what}: {k} as the proposal's read gives it");
        }
        assert_eq!(e["execute"], json!(execute), "{what}");
        assert_eq!((e["closedWhy"].clone(), refused(&e)), (J::Null, fails.clone()), "{what}: {e}");
    }
    // The action itself, not only the read's copy of it.
    let e = effect(&[0x81; 32], pa::PAIR_TRANSFER);
    assert_eq!((e["action"]["amount"].clone(), e["action"]["to"]["kind"].clone()), (json!("250"), json!("address")));
    assert_eq!(e["does"], J::Null, "a payment's transfer is the handler's");
    let e = effect(&[0x82; 32], pa::PAIR_POLICY_SET);
    assert_eq!(e["action"], super::super::policy::policy_json(&new, None));
    let e = effect(&[0x84; 32], pa::PAIR_POLICY_CANCEL);
    assert_eq!(e["action"], json!({ "kind": CANCEL_RECOVERY, "proposalId": h32(&ZERO32) }));
    assert_eq!((e["does"]["kind"].clone(), e["does"]["cancels"].clone()), (json!("policy_cancel"), json!("recovery")));
    // Step 1's refusals.
    let e = effect(&[0x8f; 32], pa::PAIR_TRANSFER);
    assert_eq!((refused(&e), e["account"].clone()), ((json!("NOT_FOUND"), json!(1 << 16)), J::Null));
    let e = effect(&old, pa::PAIR_TRANSFER);
    assert_eq!(refused(&e), (json!("APPROVAL_FORM"), json!(1 << 16)), "{e}");
    let e = effect(&gone, pa::PAIR_POLICY_CANCEL);
    assert_eq!(refused(&e), (json!("PROPOSAL_CLOSED"), json!(1 << 16)), "{e}");
    assert_eq!((e["closedWhy"].clone(), e["execute"].clone()), (json!("expired"), json!("closed")));
    // A closed proposal sent with another pair: 0x2208 first.
    assert_eq!(refused(&effect(&gone, pa::PAIR_TRANSFER)), (json!("PROPOSAL_CLOSED"), json!(1 << 16)));
    // A listed pair other than the proposal's: 0x2215, field 2; the action
    // shown is still the proposal's own.
    let e = effect(&[0x84; 32], pa::PAIR_TRANSFER);
    assert_eq!(refused(&e), (json!("APPROVAL_FORM"), json!(2 << 16)), "{e}");
    assert_eq!(e["pair"]["kind"], json!("stopChange"));
    // 2. The schedule's bounds lowered under the proposals: three members
    // past two, before S1's rule, which isn't met; a rule's REP reads, two,
    // past one.
    let crowded = pa_views_bounded(&s, 2, 256);
    let past = (json!("ACTION_OUT_OF_BOUNDS"), json!(0));
    assert_eq!(refused(&effect_in(&crowded, &[0x82; 32], pa::PAIR_POLICY_SET)), past);
    assert_eq!(refused(&effect_in(&crowded, &[0x83; 32], pa::PAIR_RECOVERY_START)), past);
    assert_eq!(refused(&effect(&costly, pa::PAIR_POLICY_SET)), not_met, "two reads, within 256");
    assert_eq!(refused(&effect_in(&pa_views_bounded(&s, 16, 1), &costly, pa::PAIR_POLICY_SET)), past);
    // 5. Nothing waits on S1: a looser change waits policyDelayMs, a
    // recovery recoveryDelayMs, and a stricter change, S5's, applies at
    // once. A new member who has never signed is refused 0x2206 with no
    // detail, where the change's own refusal names the member.
    let e = effect(&looser, pa::PAIR_POLICY_SET);
    assert_eq!(refused(&e), none, "{e}");
    assert_eq!((e["does"]["kind"].clone(), e["does"]["atOnce"].clone()), (json!("policy_set"), json!(false)));
    assert_eq!(e["does"]["appliesAtMs"], json!((at + rules.policy_delay_ms).to_string()));
    let e = effect(&recover, pa::PAIR_RECOVERY_START);
    assert_eq!((refused(&e), e["does"]["kind"].clone()), (none.clone(), json!("recovery_start")), "{e}");
    assert_eq!(e["does"]["appliesAtMs"], json!((at + rules.recovery_delay_ms).to_string()));
    let e = effect(&stricter, pa::PAIR_POLICY_SET);
    assert_eq!((refused(&e), e["does"]["atOnce"].clone()), (none.clone(), json!(true)), "{e}");
    let e = effect(&unproven, pa::PAIR_POLICY_SET);
    assert_eq!(refused(&e), (json!("MEMBER_UNPROVEN"), json!(0)), "{e}");
    assert_eq!(refused(&e["does"]), (json!("MEMBER_UNPROVEN"), json!((2 << 16) + 3)), "c, the third member");
    // A recovery waits on S1: the stop carries out and cancels it, and the
    // looser change is refused 0x220F. Then a looser change waits: the
    // recovery is refused 0x2211.
    let waiting = |s: &mut State, kind: u8| {
        let mut rec = chain_exec::policy::record(&*s, &S1).unwrap().unwrap();
        rec.pending = Some(chain_exec::policy::pending(kind, plain.clone(), now, 86_400_000).unwrap());
        chain_exec::policy::put(s, &S1, &rec).unwrap();
        pa_views(s)
    };
    let views = waiting(&mut s, PendingPolicy::RECOVERY);
    let e = effect_in(&views, &[0x84; 32], pa::PAIR_POLICY_CANCEL);
    assert_eq!(refused(&e), none, "{e}");
    assert_eq!((e["does"]["kind"].clone(), e["does"]["cancels"].clone()), (json!("policy_cancel"), json!("recovery")));
    let e = effect_in(&views, &looser, pa::PAIR_POLICY_SET);
    assert_eq!(refused(&e), (json!("RECOVERY_PENDING"), json!(0)), "{e}");
    let views = waiting(&mut s, PendingPolicy::WEAKENING);
    let e = effect_in(&views, &recover, pa::PAIR_RECOVERY_START);
    assert_eq!(refused(&e), (json!("WEAKENING_PENDING"), json!(0)), "{e}");
    // S4's record can't be read, and the stop on it is open: 422, never a
    // refusal it can't be sure of.
    let r = describe_op(&views, &exec(&cut, pa::PAIR_POLICY_CANCEL), &a);
    assert_eq!(r.err(), Some((422, "unreadable_rules")));
    // A proposal record cut short: 500, never an effect.
    let short = [0x8e; 32];
    stored(&mut s, &S1, &short, &stop, 0b11, later);
    let whole = s.get(&keys::proposal(&short)).unwrap().unwrap();
    s.set(&keys::proposal(&short), whole[..whole.len() - 1].to_vec()).unwrap();
    let r = describe_op(&pa_views(&s), &exec(&short, pa::PAIR_POLICY_CANCEL), &a);
    assert_eq!(r.err(), Some((500, "state")));
    // A pair the row doesn't list: no effect, as before.
    for pair in [(code::BALANCE_TRANSFER, 2), (0x0D03, 1)] {
        assert_eq!(effect(&[0x81; 32], pair), J::Null, "{pair:?}");
    }
}

#[test]
fn main_stage_is_listed_only_with_network_approval_and_execution() {
    use chain_tx::network;
    let mut v = pa_views(&state());
    let cases = |v: &Views| {
        let d = super::super::draft::ops_json(v).unwrap();
        let mut result = Vec::new();
        for row in d["ops"].as_array().unwrap() {
            if let Some(forms) = row["variant"]["cases"].as_array() {
                for form in forms {
                    if form["opType"] == network::PAIR.0 && form["opVersion"] == network::PAIR.1 {
                        result.push((row["opType"].clone(), row["opVersion"].clone(), form.clone()));
                    }
                }
            }
        }
        result
    };
    assert!(cases(&v).is_empty());
    let preview = Rules::rule19_preview(NID);
    v.schedule = Arc::new((*v.schedule).clone().map_rule_sets(|_| preview.clone()));
    let rows = cases(&v);
    assert_eq!(rows.len(), 1);
    let (op, ver, form) = &rows[0];
    assert_eq!(op, &json!(code::PROPOSAL_CREATE));
    assert_eq!(ver, &json!(2));
    let w = Wallet::from_seed(b"Main Stage example");
    let fields = json!({
       "account":h32(&network::account()),"expiresAt":T0+86_400_000,
       "opType":network::PAIR.0,"opVersion":network::PAIR.1,
       "action":{"decisionId":h32(&[4;32])},"creatorIndices":[0]
    });
    let d = super::super::draft::build_draft(&v, &req(2, fields.clone(), &w), None).unwrap();
    assert_eq!(form["primaryType"], d["typedData"]["primaryType"]);
    assert_eq!(form["body"], d["typedData"]["types"]["ProposalCreate2MainStageBody"]);
    for missing in &network::OPS[1..] {
        let mut closed = preview.clone();
        closed.ops.retain(|pair| pair != missing);
        v.schedule = Arc::new((*v.schedule).clone().map_rule_sets(|_| closed.clone()));
        assert!(cases(&v).is_empty());
        assert!(super::super::draft::build_draft(&v, &req(2, fields.clone(), &w), None).is_err());
    }
}

const NETWORK_CODES: [u16; 9] = [0x0D03, 0x0D04, 0x0D05, 0x0D07, 0x0D08, 0x110E, 0x110F, 0x1305, 0x1306];

fn network_body(op: u16) -> J {
    let word = h32(&[4; 32]);
    let action = match op {
        0x0D03 => json!({
            "line": h(&[2; 20]), "from": h(&[3; 20]), "target": h(&[4; 20]),
            "targetCodeHash": h32(&ZERO32), "value": 0, "operation": 0, "gasLimit": 30_000,
            "callDataHash": h32(&chain_tx::hash::keccak256(&[8])), "data": "0x08",
            "notBefore": 0, "noticeSec": 604_800, "windowSec": 172_800, "seq": 0
        }),
        0x0D04 => json!({"targetIndex": 0, "targetEntryId": word}),
        0x0D05 => json!({"line": h(&[4; 20]), "limit": 2, "value": 102}),
        0x0D07 => json!({"registerLine": 3, "register": h(&[3; 20]), "clear": 0, "endAtSec": 0}),
        0x0D08 => json!({"decisionId": word}),
        0x0D20 => json!({
            "destinationChainId": "31337", "receiver": h(&[7; 20]),
            "actionType": word, "payloadHash": h32(&[5; 32]),
            "validFromMs": (T0 + 100_001).to_string(), "validUntilMs": (T0 + 200_003).to_string()
        }),
        0x110E | 0x110F => json!({"championId": word}),
        0x1305 => json!({
            "setting": {
                "index": 1, "kind": 1, "remoteToken": h32(&address_word(&[7; 20])),
                "contracts": [h32(&address_word(&[4; 20]))], "decimals": 18,
                "symbol": "", "cap": 100_000, "minAmount": 5, "status": 1
            },
            "openRegister": 2
        }),
        0x1306 => json!({
            "lineId": word, "successor": h32(&address_word(&[5; 20])),
            "registerLine": 3, "withdraw": 0, "openRegister": 2
        }),
        _ => unreachable!(),
    };
    json!({
        "account": h32(&chain_tx::network::account()), "expiresAt": T0 + 86_400_000,
        "opType": op, "opVersion": 1, "action": action, "creatorIndices": [0]
    })
}

fn network_forms(rules: &Rules, expected: &[u16]) {
    use super::super::draft::{build_draft, ops_json};
    use chain_tx::{network, proposal_actions as pa, schema::registry};
    let w = Wallet::from_seed(b"network proposal discovery");
    let mut v = views_of(&state(), None);
    v.network_id = rules.network_id;
    v.schedule = Arc::new(schedule().map_rule_sets(|_| rules.clone()));
    let listed = ops_json(&v).unwrap();
    assert_eq!(listed["ruleVersion"], rules.version);
    assert_eq!(listed["currencyAsset"], h32(&rules.currency_asset));
    let rows = listed["ops"].as_array().unwrap();
    for (op, ver) in [(code::PROPOSAL_CREATE, 2), (code::PROPOSAL_APPROVE, 3)] {
        let forms: Vec<_> = rows.iter().filter(|r| r["opType"] == op && r["opVersion"] == ver).collect();
        assert_eq!(forms.len(), usize::from(rules.runs(op, ver)));
        if let Some(form) = forms.first() {
            let cases = form["variant"]["cases"].as_array().unwrap();
            let extra = if op == code::PROPOSAL_CREATE { expected.len() } else { 0 };
            assert_eq!(cases.len(), pa::PAIRS.len() + extra);
            for (case, &(pair, _)) in cases.iter().zip(pa::PAIRS.iter()) {
                assert_eq!(case["opType"], pair.0);
                assert_eq!(case["opVersion"], pair.1);
                assert_eq!(case["primaryType"], pa::variant_primary(op, ver, pair).unwrap());
            }
        }
    }
    assert!(!rows.iter().any(|row| row["opType"] == 0x0D07 || row["opType"] == 0x0D20));
    for action in NETWORK_CODES.into_iter().chain([0x0D20]) {
        let cases: Vec<_> = rows
            .iter()
            .flat_map(|r| r["variant"]["cases"].as_array().into_iter().flatten())
            .filter(|case| case["opType"] == action && case["opVersion"] == 1)
            .collect();
        let d = build_draft(&v, &req(2, network_body(action), &w), None);
        if !expected.contains(&action) {
            assert!(cases.is_empty(), "0x{action:04x}");
            assert!(d.is_err(), "0x{action:04x}");
            continue;
        }
        assert_eq!(cases.len(), 1, "0x{action:04x}");
        let form = cases[0];
        let names = network::names((action, 1)).unwrap();
        let d = d.unwrap_or_else(|e| panic!("0x{action:04x}: {e:?}"));
        let types = &d["typedData"]["types"];
        assert_eq!(form["primaryType"], names.create);
        assert_eq!(form["primaryType"], d["typedData"]["primaryType"]);
        assert_eq!(form["body"], types[names.create_body]);
        for name in [names.create_body, names.body] {
            let fields: Vec<_> = registry()
                .fields(name)
                .unwrap()
                .iter()
                .map(|(n, t)| json!({"name": n, "type": t.eip712_name()}))
                .collect();
            assert_eq!(types[name], json!(fields));
        }
        let mut bad = network_body(action);
        bad["opVersion"] = json!(2);
        assert!(build_draft(&v, &req(2, bad, &w), None).is_err());
    }
}

#[test]
fn network_discovery_matches_explicit_drafts_and_types() {
    for version in [17, 18] {
        let mut rules = Rules::rule19_preview(NID);
        rules.version = version;
        rules.define(chain_tx::versions::definition(version).unwrap());
        network_forms(&rules, &[]);
    }
    for version in crate::tests_tx_ops::JOINT_VERSIONS {
        let rules = crate::tests_tx_ops::joint_fixture(version);
        let mut expected = vec![0x0D03, 0x0D04, 0x0D05, 0x0D08, 0x110E, 0x110F, 0x1305, 0x1306];
        if matches!(version, 20 | 21) {
            expected.extend([0x0D07, 0x0D20]);
        }
        network_forms(&rules, &expected);
    }
    // The rehearsal keeps register-end and never lists the outbound action.
    // The Ethereum date change leaves its currency alone.
    let mut preview = Rules::rule19_preview(NID);
    network_forms(&preview, &NETWORK_CODES);
    preview.version = 20;
    assert!(preview.private_base_19());
    network_forms(&preview, &NETWORK_CODES);
    preview.currency_asset = chain_tx::ids::asset_6529();
    assert!(!preview.private_base_19());
    assert!(!chain_tx::network::listed(&preview, chain_tx::network::OUTBOUND));
    preview.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert!(preview.private_base_19());
    network_forms(&preview, &NETWORK_CODES);
}

#[test]
fn network_discovery_requires_every_carrier() {
    for missing in chain_tx::network::OPS {
        for mut rules in [Rules::rule19_preview(NID), crate::tests_tx_ops::joint_fixture(20)] {
            rules.ops.retain(|pair| *pair != missing);
            network_forms(&rules, &[]);
        }
    }
}
