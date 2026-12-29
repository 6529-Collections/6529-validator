//! Check the path from a wallet's unsigned draft to native admission.
//! The private executor supplies the signatures and each request's reads.
use super::*;
use crate::api_mode::policy;
use chain_tx::header::{ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER};

mod cosigned;

type Form = (u16, u16);

#[derive(Default)]
struct Route {
    successes: usize,
    submitted: bool,
    ready: bool,
}

#[derive(Default)]
pub(super) struct Submissions {
    // Exact drafts that executed successfully, counted by signing route.
    counts: BTreeMap<Form, BTreeMap<&'static str, Route>>,
}

impl Submissions {
    pub(super) fn record(
        &mut self,
        v: &Views,
        a: &envelope::Admitted,
        draft: &J,
        wire: &[u8],
        result: TxOutcome,
        wallet_review: Option<&J>,
    ) {
        let tx = &a.tx;
        let form = (tx.op_type, tx.op_version);
        let route = match (tx.header.key_type, tx.signatures.as_slice()) {
            (1, [_]) => "wallet",
            _ => entries(v, a, draft, wire, result),
        };
        if result.code != 0 {
            return;
        }
        let count = self.counts.entry(form).or_default().entry(route).or_default();
        if count.successes == 0 {
            // Drop all entries from the same draft. Even a contract's
            // empty signature requires an explicit entry of its key type.
            let blank = json!({"unsigned":draft["unsigned"],"signatures":[]});
            let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
            let stripped = draft::signed_bytes_at(blank.as_object().unwrap(), Some(r)).unwrap();
            missing_entry(v, &stripped, 1);
        }
        count.successes += 1;
        let at = v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap();
        let early = envelope::check_window(&tx.header, at).is_err();
        let available = !early || matches!(form, (0x0D0A | 0x0D0B, 1));
        if available && route == "wallet" && !count.ready {
            // Keep the original review, including a voted opening's
            // captured fee market. Only deferred jobs need a fresh review.
            let original = wallet_review.unwrap();
            let later = early.then(|| fixture::describe(&following(v), tx).unwrap());
            let reviewed = later.as_ref().unwrap_or(original);
            if reviewed["ready"] == true {
                assert_eq!(reviewed["complete"], true);
                assert_eq!(reviewed["txId"], draft["txId"]);
                assert_eq!(reviewed["window"]["state"], "open");
                count.ready = true;
                println!("DRAFT_READY|{:04X}|{}|{}|{}", form.0, form.1, u8::from(early), h32(&a.tx_id));
            }
        }
        if !count.submitted && available {
            endpoint(v, a, draft, wire, early);
            count.submitted = true;
            println!("DRAFT_SUBMIT|{:04X}|{}|{route}|{}|{}", form.0, form.1, u8::from(early), h32(&a.tx_id));
        } else if form == (0x010B, 1) && !early {
            // Test both policy cancellation cases. The wallet's prediction
            // and the driver's decision to accept a request are distinct.
            endpoint(v, a, draft, wire, false);
        }
    }

    pub(super) fn require_catalogue(&self, r: &Rules) {
        for &(code, version) in &r.ops {
            assert!(self.counts.contains_key(&(code, version)), "no successful draft for {code:04X}.{version}");
            for (route, rec) in &self.counts[&(code, version)] {
                assert!(rec.submitted, "no submit for {code:04X}.{version} {route}");
                if *route == "wallet" {
                    assert!(rec.ready, "no complete and ready wallet review for {code:04X}.{version}");
                }
            }
        }
    }

    pub(super) fn report(self, forms: usize) {
        println!("DRAFT_TOTAL|{}|{forms}", self.counts.len());
        for ((code, version), routes) in self.counts {
            for (route, count) in routes {
                println!("DRAFT_ROUTE|{code:04X}|{version}|{route}|{}", count.successes);
            }
        }
    }
}

// An in-memory relay checks the exact bytes handed to the driver by
// /v1/submit. It never starts a listener or forwards to a live pool.
fn endpoint(v: &Views, a: &envelope::Admitted, made: &J, wire: &[u8], early: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hub = Hub::local();
    let calls = Arc::new(AtomicUsize::new(0));
    let expected = wire.to_vec();
    let tx_id = a.tx_id;
    let slot = v.head.at.slot + 1;
    let eligible_ms = v.schedule.slot_start_ms(slot + u64::from(early)).unwrap();
    hub.set_driver(relaying(calls.clone(), move |bytes, reply| {
        assert!(bytes == expected, "submit changed the signed request");
        reply(Some(Ok(chain_node::shell::Added { tx_id, eligible_ms })));
        true
    }));
    let view = {
        let mut view = views_with(&v.head.state, None, (*v.schedule).clone());
        view.network_id = v.network_id;
        view.head.at = v.head.at;
        view.made_ms = v.made_ms;
        view
    };
    hub.set_views(view);
    let mut input = split_input(&a.tx, &made["unsigned"]);
    let entries = input["signatures"].take();
    input["signatures"] = json!([]);
    let miss = post(&hub, "/v1/submit", &input);
    assert_eq!(miss.status, 422);
    assert_eq!(miss.json()["error"]["code"], "inadmissible");
    input["signatures"] = entries;
    if early {
        let too_soon = post(&hub, "/v1/submit", &input);
        assert_eq!(too_soon.status, 422);
        assert_eq!(too_soon.json()["error"]["code"], "inadmissible");
        hub.set_views(following(v));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let sent = post(&hub, "/v1/submit", &input);
    assert_eq!(sent.status, 200, "submit {:04X}.{}", a.tx.op_type, a.tx.op_version);
    assert_eq!(sent.json()["data"]["txId"], h32(&tx_id));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

fn missing_entry(v: &Views, wire: &[u8], index: u32) {
    let reject = chain_tx::Reject::signatures(chain_tx::codes::SIGNATURE_LIST, index);
    let Err(err) = draft::precheck(v, wire) else { panic!("accepted a missing signature entry") };
    assert_eq!((err.status, err.code), (422, "inadmissible"));
    assert_eq!(err.message, draft::reject_error(reject, "").message);
}

// Contract, group and session entries do not recover an EOA over txId.
// Their authorization is checked by the executor against the captured
// state. The wallet must keep the entry type and must not show an EOA.
fn entries(v: &Views, a: &envelope::Admitted, made: &J, wire: &[u8], receipt: TxOutcome) -> &'static str {
    let tx = &a.tx;
    let details = policy::tx_details(tx);
    let rows = details["signers"].as_array().unwrap();
    assert_eq!(rows.len(), tx.signatures.len());
    for (row, s) in rows.iter().zip(&tx.signatures) {
        assert_eq!(row["role"], s.role);
        assert_eq!(row["keyType"], s.key_type);
        if s.key_type == 1 {
            let addr = chain_tx::sig::wallet_signer(&Native, &a.tx_id, s.key_type, &s.sig, &s.proof).unwrap();
            assert_eq!(row["address"], h(&addr));
        } else {
            assert_eq!(row["address"], J::Null);
        }
    }
    let first = &tx.signatures[0];
    assert_eq!((first.role, first.key_type), (ROLE_SIGNER, tx.header.key_type));
    let route = match (tx.header.key_type, tx.op_type) {
        (1, 0x010F | 0x0113) => {
            assert_eq!(tx.signatures.len(), 2);
            let second = &tx.signatures[1];
            assert_eq!(second.key_type, 1);
            let mut incomplete = tx.clone();
            incomplete.signatures.pop();
            missing_entry(v, &incomplete.encode().unwrap(), 0);
            if tx.op_type == 0x010F {
                assert_eq!(second.role, ROLE_JOINER);
                // Gather in the opposite order. The wallet recognizes
                // the joining address and restores the signed list.
                let signed = json!({"unsigned":made["unsigned"],"signatures":[h(&second.sig),h(&first.sig)]});
                let reviewed = policy::describe(v, signed.as_object().unwrap(), None).unwrap();
                assert_eq!(reviewed["complete"], true);
                assert_eq!(reviewed["joiner"], rows[1]["address"]);
                assert_eq!(reviewed["typedData"], made["typedData"]);
                assert_eq!(reviewed["txId"], made["txId"]);
                let reply = json!({"unsigned":made["unsigned"],"signatures":reviewed["submit"]});
                let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
                assert!(draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap() == wire);
                "joiner"
            } else {
                assert_eq!(second.role, ROLE_MERGE_SOURCE);
                "merge-source"
            }
        }
        (1, 0x1801 | 0x1807 | 0x1809 | 0x184B | 0x1881 | 0x1889 | 0x188A | 0x188C) => {
            cosigned::review(v, a, made, wire, receipt)
        }
        (2, 0x1103) => {
            assert!(tx.header.is_session_key());
            assert_ne!(tx.header.auth_ref, ZERO32);
            assert_eq!((tx.signatures.len(), first.sig.len()), (1, 64));
            "session"
        }
        (3, 0x0126) => {
            assert_eq!(tx.signatures.len(), 1);
            assert!(first.sig.is_empty() && first.proof.is_empty());
            "contract"
        }
        (4, 0x0511 | 0x0512) => {
            assert!(tx.header.is_epoch_key());
            assert_eq!((tx.signatures.len(), first.sig.len()), (1, 64));
            "epoch"
        }
        _ => panic!("unexpected signing route {:04X}.{}", tx.op_type, tx.op_version),
    };
    println!("ENTRY_REVIEW|{:04X}|{}|{route}|{}", tx.op_type, tx.op_version, h32(&a.tx_id));
    route
}

// Hold the captured state fixed. A request made partway through the
// slot is too early at that slot's start. Check the identical bytes
// again at the next slot without claiming execution in that slot.
fn following(v: &Views) -> Views {
    let slot = v.head.at.slot + 1;
    let mut later = views_with(&v.head.state, None, (*v.schedule).clone());
    later.network_id = v.network_id;
    later.made_ms = v.schedule.slot_start_ms(slot + 1).unwrap();
    later.head.at = Point { slot, time_ms: v.schedule.slot_start_ms(slot).unwrap(), ..v.head.at };
    later
}

pub(super) fn next_slot(v: &Views, a: &envelope::Admitted, wire: &[u8]) {
    let slot = v.head.at.slot + 1;
    let later = following(v);
    let accepted = draft::precheck(&later, wire).unwrap();
    assert_eq!(accepted.tx_id, a.tx_id);
    assert!(accepted.tx == a.tx);
    println!("NEXT_SLOT_REVIEW|{:04X}|{}|{slot}|{}|{}", a.tx.op_type, a.tx.op_version, slot + 1, h32(&a.tx_id));
}

// Only the synthetic action clock and its own deterministic test wallets
// can sign a second reservation. The changed limit must be the sole
// difference. Check the new bytes against the original admission state.
pub(super) fn with_margin(v: &Views, a: &envelope::Admitted, made: &J, next: u64, receipt: TxOutcome) {
    let slot = v.head.at.slot + 1;
    let r = v.schedule.rules_at(slot).unwrap();
    assert!(actions::active(r));
    assert_eq!(a.tx.network_id, actions::NET);
    assert_eq!((a.tx.header.key_type, a.tx.signatures.len()), (1, 1));
    let wallet = (1..=63).map(opening::wallet).find(|w| w.key_id() == a.tx.header.key_id).unwrap();
    assert!(wallet.entry(&a.tx_id) == a.tx.signatures[0]);
    let mut tx = a.tx.clone();
    tx.header.max_work = next;
    let id = tx.tx_id().unwrap();
    assert_ne!(id, a.tx_id);
    assert_eq!(h32(&id), made["txId"]);
    assert!(h(&tx.unsigned_bytes().unwrap()) == made["unsigned"]);
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let stale = tx.encode().unwrap();
    // The wallet's precheck defers the membership of a wallet with a
    // policy to native admission. Such a wallet can have several keys.
    let expected = if matches!(tx.op_type, 0x0140 | 0x0142) {
        assert_eq!(draft::precheck(v, &stale).unwrap().tx_id, id);
        chain_tx::codes::KEY_NOT_BOUND
    } else {
        let Err(err) = draft::precheck(v, &stale) else { panic!("wallet accepted stale signature") };
        assert_eq!((err.status, err.code), (422, "inadmissible"));
        chain_tx::codes::BAD_SIGNATURE
    };
    let Err(chain_exec::Fail::Rule(reason)) =
        chain_exec::tx::admit_signed_at(&v.head.state, &stale, r, &block, &Native)
    else {
        panic!("stale reservation must fail native admission")
    };
    assert_eq!(reason, chain_tx::Reject::signatures(expected, 1));
    println!("MARGIN_STALE|{:04X}|{}|{:04X}|{}", tx.op_type, tx.op_version, reason.code, reason.detail);
    tx.signatures[0] = wallet.entry(&id);
    let signed = json!({"unsigned":made["unsigned"],"signatures":[h(&tx.signatures[0].sig)]});
    let review = policy::describe(v, signed.as_object().unwrap(), None).unwrap();
    assert_eq!(review["typedData"], made["typedData"]);
    assert_eq!(review["txId"], made["txId"]);
    assert_eq!(review["complete"], true);
    assert_eq!(review["workOk"], true);
    assert_eq!(review["ready"], true);
    if tx.op_type == chain_tx::standing::CLAIM {
        let stored = draft::stored_bound(&v.head, &a.op, &tx.header.principal, r);
        let stateless = chain_tx::work::admission_bound_stored(&a.op, &tx.signatures, r, false, &stored).unwrap();
        let exact = chain_exec::handlers::standing::price_bound(&v.head.state, &a.op, stateless).unwrap();
        assert_eq!(exact, a.tx.header.max_work);
        assert!(stateless > next);
        println!("CLAIM_BOUNDS|{stateless}|{exact}|{next}|{}", stateless - exact);
    }
    println!(
        "MARGIN_POLICY|{:04X}|{}|{}|{}|{}|{}|{}|{}",
        tx.op_type,
        tx.op_version,
        review["ready"],
        review["window"]["state"],
        review["nonce"]["state"],
        review["workOk"],
        review["admission"]["code"],
        review["effect"]["fails"]["code"]
    );
    let reply = json!({"unsigned":made["unsigned"],"signatures":review["submit"]});
    let wire = draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap();
    assert!(wire == tx.encode().unwrap());
    assert_eq!(draft::precheck(v, &wire).unwrap().tx_id, id);
    let (admitted, _) = chain_exec::tx::admit_signed_at(&v.head.state, &wire, r, &block, &Native).unwrap();
    assert_eq!(admitted.tx_id, id);
    assert!(admitted.tx == tx);
    endpoint(v, &admitted, made, &wire, false);
    charge(v, block, r, &a.tx.encode().unwrap(), receipt);
    charge(v, block, r, &wire, receipt);
    println!(
        "MARGIN_ADMITTED|{:04X}|{}|{}|{next}|{}|{}",
        tx.op_type,
        tx.op_version,
        a.tx.header.max_work,
        h32(&a.tx_id),
        h32(&id)
    );
}

pub(super) fn execute(
    state: &State,
    block: chain_exec::Block,
    rules: &Rules,
    wire: &[u8],
) -> (envelope::Admitted, chain_exec::Executed) {
    run_paid(state, block, rules, wire, &chain_exec::tdh::HeldLists::new())
}

pub(super) fn run_paid(
    state: &State,
    block: chain_exec::Block,
    rules: &Rules,
    wire: &[u8],
    lists: &chain_exec::tdh::HeldLists,
) -> (envelope::Admitted, chain_exec::Executed) {
    use chain_exec::{
        fees::{self, BlockFees, FeeStep},
        nonce, tx, EntryOrdinal, Env,
    };
    let params = Params::lone(rules.clone());
    let pricing = chain_node::read::fee_rules_of(rules).unwrap();
    let fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(state, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let env = Env { params: &params, block, tdh: lists, entry_ordinal: &EntryOrdinal::new() };
    let (a, signers) = tx::admit_signed_at(state, wire, rules, &block, &Native).unwrap();
    let step = FeeStep::new(&fees, signers.fee_allowance, rules)
        .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(rules.slot_ms)));
    let result = tx::execute_charged(state, &env, &a, &signers.cosigners, &step).unwrap();
    let chain_exec::TxOutcome::Executed(out) = result else { panic!("reservation was refused") };
    let paid = out.fee.as_ref().unwrap();
    assert_eq!(paid.charge + paid.refund, step.terms().unwrap().reserve());
    let mut after = state.fork();
    after.apply(&out.diff).unwrap();
    let pool =
        |s: &State| money::balance(s, keys::HolderKind::System, &fees::fee_pool(), &rules.currency_asset).unwrap();
    assert_eq!(pool(&after), pool(state) + paid.charge);
    nonce::check(state, &a).unwrap();
    assert!(
        matches!(nonce::check(&after,&a),Err(chain_exec::Fail::Rule(e)) if e==chain_tx::Reject::header(chain_tx::codes::NONCE,7))
    );
    (a, out)
}

// Execute each alternative separately from the same sparse pre-state.
// Only the refund changes. Work and fees match the original request.
fn charge(v: &Views, block: chain_exec::Block, rules: &Rules, wire: &[u8], receipt: TxOutcome) {
    let (a, out) = execute(&v.head.state, block, rules, wire);
    assert_eq!((out.code, out.detail, out.ru_used), (0, receipt.detail, receipt.ru_used));
    let paid = out.fee.unwrap();
    assert_eq!(paid.charge, receipt.fee_paid);
    println!(
        "MARGIN_CHARGE|{:04X}|{}|{}|{}|{}|{}|{}",
        a.tx.op_type,
        a.tx.op_version,
        a.tx.header.max_work,
        out.ru_used,
        paid.charge,
        paid.refund,
        h32(&a.tx_id)
    );
}
