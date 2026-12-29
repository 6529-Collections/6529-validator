//! Two explicitly different profiles. The ordinary calendar neither
//! accepts IDENTITY_KEEP nor turns on the contract signing gate.
use super::*;
use chain_exec::{
    bindings::held,
    membership, policy,
    typed::{AccountPolicy, Hold, PendingPolicy, PendingTerms, Principal},
};
use chain_tx::{
    approvals::{self as ap, ApprovalProve, ListEntry},
    codes::{self, Reject},
    header::{SigEntry, ROLE_COSIGNER},
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};

fn next(view: &dyn StateView, account: &B32, signer: &B32) -> u64 {
    let shared = membership::principal(view, account).unwrap().kind == Principal::SHARED;
    nonce::expected(view, account, if shared { &ZERO32 } else { signer }, 0).unwrap()
}

fn signed(x: &Run, account: B32, op: Op) -> SignedTx {
    let key = wallet(1);
    let r = &x.p.rules;
    let mut tx = SignedTx {
        network_id: r.network_id,
        header: TxHeader {
            rule_version: r.version,
            principal: account,
            key_type: 1,
            key_id: key.key_id(),
            nonce: next(&x.s, &account, &key.key_id()),
            not_before: x.now - 1000,
            expires_at: x.now + 60000,
            fee_mode: 3,
            max_fee: 20 * ONE,
            max_work: r.max_tx_work,
            ..TxHeader::default()
        },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    tx.signatures.push(key.entry(&tx.tx_id().unwrap()));
    tx
}

// The application harness signs entry zero only and uses its fixed
// calendar. Carry the actual list from admission to the charged handler
// on these profiles, including the contract co-signer's receipt.
fn charged(x: &mut Run, profile: &str, signed: &SignedTx, duplicate: Reject) {
    let block = Block { height: x.height, time_ms: x.now };
    let r = &x.p.rules;
    let bytes = signed.encode().unwrap();
    let id = signed.tx_id().unwrap();
    let pricing = if r.fee_resources.is_empty() {
        FeeRules::v1()
    } else {
        FeeRules::new(
            r.fee_resources
                .iter()
                .map(|(k, v)| {
                    (
                        *k,
                        FeeResource {
                            kind: v.kind,
                            section_id: v.section_id,
                            target_per_slot: v.target_per_slot,
                            max_per_block: v.max_per_block,
                            min_base_fee: v.min_base_fee,
                            change_denominator: v.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .unwrap()
    };
    let fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let (bp, wp) = pricing.txs_base_fees(&fees.base_fees).unwrap();
    let evaluate = |view: &dyn StateView| {
        let (a, signers, listed) = match tx::admit_listed(view, &bytes, r, &block, &Native) {
            Ok(values) => values,
            Err(chain_exec::Fail::Rule(e)) => return Err(e),
            Err(e) => panic!("admission failed: {e:?}"),
        };
        assert_eq!(id, a.tx_id);
        let step = FeeStep::new(&fees, signers.fee_allowance, r)
            .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
        let env = Env { block, params: &x.p, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_charged_in(
            view,
            &env,
            &chain_exec::consensus::NoRosters,
            &a,
            &signers.cosigners,
            &listed,
            &step,
        )
        .unwrap()
        {
            TxOutcome::Executed(e) => {
                let charge = e.fee.as_ref().unwrap();
                assert_eq!(charge.charge + charge.refund, step.terms().unwrap().reserve());
                assert!(e.ru_used <= r.max_tx_work);
                Ok(e)
            }
            TxOutcome::Inadmissible(e) => Err(e),
        }
    };
    let rec = Recorder::new(&x.s);
    let out = evaluate(&rec).unwrap();
    assert_eq!((out.code, out.detail), (0, 0));
    let amount = out.fee.as_ref().unwrap().charge;
    assert_eq!(amount, bp * bytes.len() as u128 + wp * u128::from(out.ru_used));
    assert!(amount > 0);
    let mut keys = rec.keys();
    keys.extend(out.diff.keys().cloned());
    let (app, reg) = x.s.roots();
    let mut witness = State::decode_witness(&x.s.witness(&keys).encode_witness(), &app, &reg).unwrap();
    assert_eq!(evaluate(&witness).unwrap(), out);
    reopened(&x.s, x.height, Some(&out.diff), Some(&out), |v, repeated| {
        if !repeated {
            return Some(evaluate(v).unwrap());
        }
        assert_eq!(evaluate(v).unwrap_err(), duplicate);
        assert_eq!(next(v, &signed.header.principal, &signed.header.key_id), signed.header.nonce + 1);
        None
    });
    let balance = |s: &State, kind, account| money::balance(s, kind, &account, &x.p.currency_asset).unwrap();
    let payer = |s: &State| balance(s, HolderKind::Principal, signed.header.principal);
    let pool = |s: &State| balance(s, HolderKind::System, fees::fee_pool());
    let (before, collected) = (payer(&x.s), pool(&x.s));
    x.s.apply(&out.diff).unwrap();
    witness.apply(&out.diff).unwrap();
    assert_eq!(x.s.roots(), witness.roots());
    assert_eq!(payer(&x.s), before - amount);
    assert_eq!(pool(&x.s), collected + amount);
    x.height += 1;
    println!(
        "AUX-SIGNED|{profile}|{:04X}|{}|{}|{amount}|{:04X}|{}",
        signed.op_type,
        signed.op_version,
        out.ru_used,
        duplicate.code,
        chain_tx::hash::hex(&id)
    );
}

#[test]
fn profile_l_keeps_its_own_signed_round() {
    let mut x = Run::new();
    assert!(!x.p.rules.accepts_op(Op::IdentityKeep.code(), 1));
    x.p = Params::with_later_ops();
    assert!(!actions::active(&x.p.rules));
    assert!(x.p.rules.accepts_op(Op::IdentityKeep.code(), 1));
    x.s = State::new();
    opening::people(&mut x.s, &x.p, 1);
    let day = x.funded_day();
    let p = person(1);
    let w = wallet(1).address();
    let pr = membership::principal(&x.s, &p).unwrap();
    typed::put(&mut x.s, &keys::principal(&p), &Principal { status: Principal::HELD, ..pr }).unwrap();
    let hold = Hold { held_day: day - 1, senior_at_hold: 1, seniors: vec![w], ..Hold::default() };
    typed::put(&mut x.s, &keys::hold(&p), &hold).unwrap();
    let keep = signed(&x, p, Op::IdentityKeep);
    charged(&mut x, "L", &keep, Reject::new(codes::KEEP_CLOSED));
    let item = single(&x, EXPIRY, 0x0f3f);
    assert_eq!(item, held::keep_due_item(&p, x.now + x.p.keep_wait_ms));
    assert!(records::exists(&x.s, &keys::keep(&p, &w)).unwrap());
    pass(&mut x, EXPIRY, &item);
    assert_eq!(membership::principal(&x.s, &p).unwrap().status, Principal::ACTIVE);
    assert!(!records::exists(&x.s, &keys::keep(&p, &w)).unwrap());
    assert!(!records::exists(&x.s, &keys::hold(&p)).unwrap());
}

fn all(keys: &[B32]) -> Policy {
    let members = keys.iter().map(|key| PolicyMember { kind: MEMBER_WALLET, id: *key }).collect();
    let rule = || {
        let mut nodes: Vec<_> = (0..keys.len() as u8).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
        if nodes.len() > 1 {
            nodes.push(PolicyNode::new(node::ALL, (0..nodes.len() as u8).collect(), vec![]));
        }
        nodes
    };
    Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule())])
}
#[test]
fn approvals_profile_signed_policy_waits_for_its_own_item() {
    use chain_exec::typed::{EthAccount, EthHeader, EthSlot};
    use chain_tx::hash::keccak256;
    let mut x = Run::new();
    assert_eq!(x.p.rules.approvals_contract, [0; 20]);
    assert!(!ap::prove_open(&x.p.rules));
    x.p.rules.approvals_contract = ap::APPROVALS_CONTRACT;
    assert!(actions::active(&x.p.rules) && ap::prove_open(&x.p.rules));
    println!("OPEN-APPROVALS|0F47|0128|{}", chain_tx::hash::hex(&x.p.rules.approvals_contract));
    let w = [0xc2; 20];
    let account = [0x61; 32];
    let pk = keys::account_policy(&account);
    let tk = keys::pending_terms(&account);
    let shared = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut x.s, &keys::principal(&account), &shared).unwrap();
    let old = all(&[addr(1), address_word(&w)]);
    policy::put(&mut x.s, &account, &AccountPolicy { policy: old.clone(), pending: None, seq: 0 }).unwrap();
    let cur = x.cur();
    money::credit(&mut x.s, HolderKind::Principal, &account, &cur, 50 * ONE).unwrap();
    let new = all(&[addr(1)]);
    let mut set = signed(&x, account, Op::PolicySet(new.clone()));
    set.signatures.push(SigEntry {
        role: ROLE_COSIGNER,
        key_type: ap::KEY_TYPE_CONTRACT,
        sig: vec![],
        proof: w.to_vec(),
    });
    let list = [ListEntry::new(0, 1, wallet(1).address()), ListEntry::new(ROLE_COSIGNER, ap::KEY_TYPE_CONTRACT, w)];
    let missing = Reject::signatures(codes::CONTRACT_PROOF_INVALID, 2);
    let check_missing = |x: &Run, t: &SignedTx| {
        let block = Block { height: x.height, time_ms: x.now };
        let got = tx::admit_listed(&x.s, &t.encode().unwrap(), &x.p.rules, &block, &Native);
        assert!(matches!(got, Err(chain_exec::Fail::Rule(e)) if e == missing));
    };
    check_missing(&x, &set);
    let id = ap::approval_id(&set.tx_id().unwrap(), &ap::signers_hash(&list));
    let proof = ApprovalProve { wallet: w, kind: ap::kind::TRANSACTION, id, number: 96, code_at: 94 };
    let r = &x.p.rules;
    let change = ap::change_id(proof.kind, &proof.id);
    let slot = ap::prove_slot(&w, &r.network_id, &change);
    let end = x.now + r.eth_approval_lifetime_ms;
    let header = EthHeader { timestamp: r.approval_facts_until - 1, ..EthHeader::default() };
    // The synthetic input facts already exist. Admission, proof use,
    // the waiting change and both queue writes go through the handlers.
    let code = [0x60, 0x01, 0x50, 0x00];
    let fact = EthSlot { proven: 1, word: ap::word(95, ap::code_facts(&code)), expires_ms: end };
    let sender = EthAccount { exists: 1, code_hash: keccak256(&code), expires_ms: end, ..EthAccount::default() };
    typed::put(&mut x.s, &keys::eth_header(96), &header).unwrap();
    typed::put(&mut x.s, &keys::eth_slot(96, &r.approvals_contract, &slot), &fact).unwrap();
    typed::put(&mut x.s, &keys::eth_account(94, &w), &sender).unwrap();
    submit(&mut x, 2, ZERO32, Op::ApprovalProve(proof), 0);
    assert!(records::exists(&x.s, &keys::eth_approval_proven(&w, &change)).unwrap());
    let mut other = signed(&x, account, Op::PolicySet(all(&[addr(2)])));
    other.signatures.push(set.signatures[1].clone());
    check_missing(&x, &other);
    x.now += u64::from(x.p.slot_ms);
    charged(&mut x, "APPROVALS", &set, missing);
    assert!(!records::exists(&x.s, &keys::eth_approval_proven(&w, &change)).unwrap());
    let due = x.now + x.p.policy_delay_ms;
    let bucket = due / DAY;
    let it = queue::item(&x.s, EXPIRY, bucket, 0).unwrap();
    assert_eq!(it, Item { kind: 0x0f47, due_time: due, object_ref: account, data: vec![0] });
    let stored = typed::get::<AccountPolicy, _>(&x.s, &pk).unwrap();
    assert_eq!(stored.policy, old);
    let waiting = stored.pending.as_ref().unwrap();
    assert_eq!(waiting.kind, PendingPolicy::WEAKENING | PendingPolicy::BY_CONTRACT_WALLET);
    assert_eq!((waiting.applies_at_ms, &waiting.policy), (due, &new));
    assert_eq!(typed::get::<PendingTerms, _>(&x.s, &tk).unwrap().status, PendingTerms::PENDING);
    let edge = (bucket + 1) * DAY;
    assert!(x.replay_due(edge - u64::from(x.p.slot_ms), false).ran.is_empty());
    let processed = x.replay_due(edge, false);
    assert_eq!(processed.ran, [(bucket, 0)]);
    assert_eq!(processed.work, 21_700);
    assert!(!records::exists(&x.s, &tk).unwrap());
    let ready = typed::get::<AccountPolicy, _>(&x.s, &pk).unwrap();
    assert_eq!(ready.pending.as_ref().unwrap().kind, PendingPolicy::WEAKENING);
    assert_eq!(policy::settled(ready, edge).unwrap().policy, new);
    assert!(x.replay_due(edge + u64::from(x.p.slot_ms), false).ran.is_empty());
    let stale = single(&x, EXPIRY, 0x0f44);
    assert_eq!(stale, Item { kind: 0x0f44, due_time: end, object_ref: address_word(&w), data: change.to_vec() });
    pass(&mut x, EXPIRY, &stale);
    assert_eq!(policy::settled(typed::get(&x.s, &pk).unwrap(), x.now).unwrap().policy, new);
}
