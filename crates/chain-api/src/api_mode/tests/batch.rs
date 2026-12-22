//! Batch payments (BATCH_TRANSFER, 0x0909, rule version 18) through API
//! mode, as the payments page sends them: `GET /v1/ops` lists the
//! operation only under a rule set that opens it, with its primary type
//! and body fields; `POST /v1/draft` takes the page's body (batch.js
//! `batchBody`), gives typed data with BatchTransferBody and BatchOutput,
//! and step 9's bound for 32 outputs; a 33rd output is refused.

use chain_exec::params::{Block, Env, Params};
use chain_tx::batch::{MAX_OUTPUTS, OPENING_RULE_VERSION};
use chain_tx::codes::{Reject, WORK_EXHAUSTED};
use chain_tx::sig::Native;

use super::entry0::{drafted, max_work, signed_at, X18};
use super::*;

/// Step 9's bound for a batch of 32 outputs at principal zero, signed by a
/// keyType 1 wallet with no policy, at a stateRuPerByte of 50: chain-tx's
/// figure for the section (`batch`'s `the_sections_prices`).
const BOUND: u64 = 2_280_750;

/// The rule sets here: row 7's preview with rule version 11's held
/// transfers, at rule version 18, as chain-tx's batch tests compose them,
/// at a stateRuPerByte of 50; batch payments open when `open`.
fn rule_sets(r: &Rules, open: bool) -> Rules {
    let r11 = chain_tx::held_transfers::opened(r.clone().into_row7_preview(), 11);
    let r = Rules { version: OPENING_RULE_VERSION, ..r11 };
    let r = if open { chain_tx::batch::opened(r) } else { r };
    Rules { state_ru_per_byte: 50, ..r }
}

/// `s` under `rule_sets(_, open)`.
fn views(s: &State, open: bool) -> Views {
    let sched =
        Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| rule_sets(r, open));
    views_with(s, None, sched)
}

/// The batch's `i`th recipient, in ascending order, none of `state()`'s
/// wallets.
fn to(i: u8) -> [u8; 20] {
    [0x40 + i; 20]
}

/// The page's draft request (batch.js `batchBody`): W's batch at principal
/// zero of `n` payments of one base unit of `cur`, to `to(1)` to `to(n)`.
fn batch(w: &Wallet, cur: &B32, n: u8) -> J {
    let outputs: Vec<J> = (1..=n).map(|i| json!({ "to": h(&to(i)), "amount": "1" })).collect();
    json!({
        "opType": "BATCH_TRANSFER",
        "principal": h32(&ZERO32),
        "signer": h(&w.address()),
        "body": { "assetId": h32(cur), "outputs": outputs },
    })
}

/// BatchTransferBody's fields as EIP-712 names them.
fn body_fields() -> J {
    json!([{ "name": "assetId", "type": "bytes32" }, { "name": "outputs", "type": "BatchOutput[]" }])
}

/// `GET /v1/ops`: no BATCH_TRANSFER at rule version 18 with the section
/// closed, and no draft of one (422); with it open, the operation at
/// opVersion 1 and principal zero, its primary type and its two body
/// fields, the outputs a list of BatchOutput.
#[test]
fn ops_list_a_batch_only_where_its_rule_set_opens_it() {
    let hub = hub("batch-ops");
    let row = |ops: &J| ops["ops"].as_array().unwrap().iter().find(|o| o["opType"] == 0x0909u16).cloned();
    hub.set_views(views(&state(), false));
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    assert_eq!(ops["ruleVersion"], 18);
    assert!(row(&ops).is_none(), "not listed with the section closed");
    let (w, cur) = (Wallet::from_seed(b"api mode batch ops"), rule_sets(&Rules::v1(NID), false).currency_asset);
    let r = post(&hub, "/v1/draft", &batch(&w, &cur, 1));
    let e = r.json()["error"].clone();
    assert_eq!((r.status, e["code"].as_str()), (422, Some("not_admitted")), "{e}");
    assert_eq!(e["message"].as_str(), Some("rule version 18 doesn't run operation 0x0909 version 1"));

    hub.set_views(views(&state(), true));
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    let b = row(&ops).expect("listed with the section open");
    assert_eq!((b["name"].as_str(), b["primaryType"].as_str()), (Some("BATCH_TRANSFER"), Some("BatchTransfer")));
    assert_eq!((b["opVersion"].as_u64(), b["principalZero"].as_bool()), (Some(1), Some(true)));
    assert!(b["variant"].is_null());
    assert_eq!(b["body"], body_fields());
}

/// The page's batch of 32, drafted: its typed data names BatchTransferBody
/// and BatchOutput, with the 32 outputs as the page sent them, and its
/// maxWork is step 9's bound, 2,280,750, with the draft's margin. Through
/// steps 1 to 8 and step 9's opening gates (`admit_signed_at`), which never
/// check the bound, then the rest of step 9, which does, and the run
/// (`execute_signed`): it runs at the bound and at the draft's maxWork, and
/// one RU below the bound step 9 refuses it (0x1009 naming maxWork). A 33rd
/// output is refused before anything is signed (400).
#[test]
fn a_batch_of_32_drafts_at_step_9s_bound_and_33_are_refused() {
    let w = Wallet::from_seed(b"api mode batch payer");
    let (cur, holder) = (rule_sets(&Rules::v1(NID), true).currency_asset, address_word(&w.address()));
    let mut s = state();
    records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    chain_exec::money::credit(&mut s, keys::HolderKind::Address, &holder, &cur, 1_000_000 * X18).unwrap();
    let hub = hub("batch-draft");
    hub.set_views(views(&s, true));
    let d = drafted(&hub, &batch(&w, &cur, 32));
    let typed = &d["typedData"];
    assert_eq!(typed["primaryType"], "BatchTransfer");
    assert_eq!(typed["types"]["BatchTransferBody"], body_fields());
    let output = json!([{ "name": "to", "type": "address" }, { "name": "amount", "type": "uint128" }]);
    assert_eq!(typed["types"]["BatchOutput"], output);
    let outputs = typed["message"]["body"]["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), MAX_OUTPUTS as usize);
    for (i, o) in outputs.iter().enumerate() {
        assert_eq!(*o, json!({ "to": h(&to(i as u8 + 1)), "amount": "1" }), "output {}", i + 1);
    }
    assert_eq!(max_work(&d), BOUND + draft::DRAFT_WORK_MARGIN);

    let v = hub.views().unwrap();
    let slot = v.head.at.slot + 1;
    let rules = v.schedule.rules_at(slot).unwrap().clone();
    let block = Block { height: v.head.at.height + 1, time_ms: v.schedule.slot_start_ms(slot).unwrap() };
    let epochs = chain_exec::EpochClock::of(&v.schedule).expect("a schedule with an entry");
    let params = Params { epochs, ..Params::new(rules.clone()) };
    let held = held_lists();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    // Steps 1 to 8 don't check the bound; step 9, in `execute_signed`, does.
    let run = |m: u64| {
        let whole = signed_at(&d, &w, m);
        let admitted = chain_exec::tx::admit_signed_at(&v.head.state, &whole, &rules, &block, &Native);
        let (a, signers) = admitted.unwrap_or_else(|_| panic!("refused before step 9 at maxWork {m}"));
        chain_exec::tx::execute_signed(&v.head.state, &env, &a, &signers.cosigners).unwrap()
    };
    for m in [BOUND, max_work(&d)] {
        match run(m) {
            chain_exec::TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (0, 0), "it runs at maxWork {m}"),
            chain_exec::TxOutcome::Inadmissible(r) => panic!("refused at maxWork {m}: {r:?}"),
        }
    }
    match run(BOUND - 1) {
        chain_exec::TxOutcome::Inadmissible(r) => assert_eq!(r, Reject::header(WORK_EXHAUSTED, 14)),
        chain_exec::TxOutcome::Executed(_) => panic!("admitted one RU below step 9's bound"),
    }

    let r = post(&hub, "/v1/draft", &batch(&w, &cur, 33));
    let e = r.json()["error"].clone();
    assert_eq!((r.status, e["code"].as_str()), (400, Some("bad_request")), "{e}");
    assert!(e["message"].as_str().unwrap_or("").starts_with("body: outputs: at most 32 items"), "{e}");
}
