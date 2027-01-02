//! Replay the signed requests emitted by the synthetic executor. Each test
//! can have different state even when a request repeats. Keep every result.
use super::*;
use chain_node::store::index::TxOutcome;
use chain_state::state::StateWrite;
use chain_tx::actions::agent_grants::{self, Profile};
use chain_tx::hash::{unhex, word_address};
use chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH;
use std::collections::BTreeMap;

mod cancel;
mod first_chain;
mod fixture;
mod mixed;
#[allow(dead_code)]
#[path = "../../../../../../chain-exec/tests/common/action_setup.rs"]
mod opening;
mod prices;
mod proposals;
mod registered_bridge;
mod standing;
mod submission;

fn draft_input(tx: &SignedTx, data: &J) -> J {
    let hd = &tx.header;
    let mut input = json!({
        "opType":tx.op_type,"opVersion":tx.op_version,"body":data["message"]["body"],
        "keyType":hd.key_type,"principal":h32(&hd.principal),
        "nonce":hd.nonce.to_string(),"nonceLane":hd.nonce_lane,"feeMode":hd.fee_mode,
        "notBefore":hd.not_before.to_string(),"expiresAt":hd.expires_at.to_string(),
        "maxWork":hd.max_work.to_string(),"maxFee":hd.max_fee.to_string(),"tipPerRu":hd.tip_per_ru.to_string()
    });
    if matches!(hd.key_type, 2 | 4) {
        input["keyId"] = json!(h32(&hd.key_id));
        if hd.key_type == 2 {
            input["authRef"] = json!(h32(&hd.auth_ref));
        }
    } else if let Some(wallet) = word_address(&hd.key_id) {
        input["signer"] = json!(h(&wallet));
    }
    if hd.fee_mode != 3 {
        input["sponsorRef"] = json!(h32(&hd.sponsor_ref));
    }
    if chain_tx::schema::devnet_registry().variant_cases(tx.op_type, tx.op_version).is_some() {
        let tag = tx.body.as_struct().unwrap()[0].as_uint().unwrap();
        input["variantCase"] = json!(u16::try_from(tag).unwrap());
    }
    input
}

mod nft_limits;

// Only the local opt-in scenario generator supplies these records. The
// resulting view covers the request's reads, not a complete chain state.
fn read_context<'a>(line: &'a str, id: &B32, v: &mut Views, time: u64) -> (u64, &'a str) {
    let mut fields = line.split('|');
    assert_eq!(unhex32(fields.next().unwrap()).unwrap(), *id);
    let height = fields.next().unwrap().parse().unwrap();
    let version: u32 = fields.next().unwrap().parse().unwrap();
    let params = fields.next().unwrap();
    let changes: Vec<_> = params
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (k, value) = s.split_once('=').unwrap();
            (k.parse().unwrap(), unhex(value).unwrap())
        })
        .collect();
    let mut state = State::new();
    for record in fields.next().unwrap().split(',').filter(|s| !s.is_empty()) {
        let (k, value) = record.split_once('=').unwrap();
        state.set(&unhex(k).unwrap(), unhex(value).unwrap()).unwrap();
    }
    v.head.state = state;
    let profile = fields.next().unwrap_or("trial");
    match profile {
        "registered-bridge" => {
            v.schedule = registered_bridge::select(time, version, params).expect("the registered bridge profile");
            v.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
        }
        "first-chain" if !params.is_empty() => {
            let (name, scheduled) =
                first_chain::agreement(time, version, height, params).expect("the exact signed agreement limits");
            v.schedule = scheduled;
            v.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
            println!("AGREEMENT_LIMITS|{name}|{height}|{}", h32(id));
        }
        "first-chain" => {
            v.schedule = first_chain::select(time, version, params).expect("the first chain activation and parameters");
            v.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
        }
        "nft-limits" => {
            let slot = calendar().slot_at_ms(time).unwrap();
            v.schedule = nft_limits::select(slot, version, &changes).expect("the complete pinned NFT limits");
        }
        "trial" | "approvals" => {
            let slot = calendar().slot_at_ms(time).unwrap();
            let base = calendar().rules_at(slot).unwrap();
            assert_eq!(base.version, version);
            if !changes.is_empty() {
                let mut r = base.clone();
                r.apply_params(&changes).unwrap();
                assert_eq!(r.network_id, actions::NET);
                assert_eq!(r.ops, base.ops);
                v.schedule = Arc::new(calendar().clone().map_rule_sets(|b| {
                    if b.version == version {
                        r.clone()
                    } else {
                        b.clone()
                    }
                }));
            }
        }
        "mandate" if !changes.is_empty() && version == SWITCH => {
            v.schedule = first_chain::switched(time, height, params)
                .or_else(|| registered_bridge::switched(time, height, params))
                .expect("the local change of currency");
            v.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
        }
        "mandate" if !changes.is_empty() => {
            // The seven preceding slots of the first-chain machine history
            // differ from the standalone mandate by exactly the ETH start.
            v.schedule = first_chain::previous(time, height, version, params).expect("the registered prior slot");
            v.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
        }
        "mandate" => {
            assert!(changes.is_empty());
            let r = opening::mandate_rules(version);
            v.network_id = r.network_id;
            v.schedule = Arc::new(calendar().clone().map_rule_sets(|_| r.clone()));
        }
        "bids" | "tickets" => {
            // These two fixtures have no activation. Use the synthetic
            // calendar for slot times only, with one fixed set of rules.
            assert!(params.is_empty());
            let selected = if profile == "bids" { Profile::Bids } else { Profile::Paid };
            let r = selected.rules();
            assert_eq!(r.version, version);
            assert_eq!(agent_grants::profile(&r), Some(selected));
            assert!(!actions::active(&r));
            v.network_id = r.network_id;
            v.schedule = Arc::new(calendar().clone().map_rule_sets(|_| r.clone()));
        }
        profile => panic!("unknown wallet profile {profile}"),
    }
    assert!(fields.next().is_none());
    (height, profile)
}

#[test]
fn offline_rights_have_no_wallet_transaction_form() {
    use agent_grants::{IDENTIFY, PAY_SIGN, TICKET_SIGN};
    let slot = calendar().entries().last().unwrap().activation_slot;
    let mut v = views(&Wallet::from_seed(b"offline grant catalogue"), slot);
    for r in [
        calendar().rules_at(slot).unwrap().clone(),
        Rules::rule19_devnet([7; 32]),
        Profile::Bids.rules(),
        Profile::Paid.rules(),
    ] {
        v.network_id = r.network_id;
        v.schedule = Arc::new(calendar().clone().map_rule_sets(|_| r.clone()));
        let profile = agent_grants::profile(&r);
        let paid = profile == Some(Profile::Paid);
        assert_eq!(r.private_ticket_payments(), paid);
        let catalogue = draft::ops_json(&v).unwrap();
        let rows = catalogue["ops"].as_array().unwrap();
        assert!(!rows.iter().any(|row| agent_grants::offline(number(&row["opType"]))));
        for code in [PAY_SIGN, TICKET_SIGN, IDENTIFY] {
            assert_eq!(r.grant_ops.contains(&code), profile.is_some() && (code != TICKET_SIGN || paid));
            assert!(!r.runs(code, 1));
            let input = json!({"opType":code,"opVersion":1,"body":{}});
            let err = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap_err();
            assert_eq!((err.status, err.code), (422, "not_admitted"));
        }
        for &(code, version) in &r.ops {
            assert_eq!(
                send::ticket_payment(&r, code, version),
                paid && version == 1 && matches!(code, 0x1016 | 0x1018 | 0x101b)
            );
        }
    }
}

// A network label alone is insufficient. Exercise the exact captured bytes
// across profiles and after changing one parameter of this same profile.
fn check_grant_profile(profile: Profile, r: &Rules, a: &envelope::Admitted, wire: &[u8], result: TxOutcome) {
    use chain_node::store::index::custody_executed;
    let (label, peer) = match profile {
        Profile::Bids => ("bids", Profile::Paid),
        Profile::Paid => ("tickets", Profile::Bids),
    };
    let tx = &a.tx;
    let code = tx.op_type;
    assert!(!agent_grants::offline(code));
    let clock = calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    for opposite in [&peer.rules(), clock.rules_at(slot - 1).unwrap(), clock.rules_at(slot).unwrap()] {
        assert_ne!(opposite.network_id, tx.network_id);
        assert!(envelope::admit(wire, opposite).is_err());
    }
    let mut changed = r.clone();
    changed.max_tx_work += 1;
    assert!(agent_grants::profile(&changed).is_none());
    assert!(!changed.private_ticket_payments());
    if let chain_tx::ops::Op::CapabilityGrant(g) = &a.op {
        assert_eq!((tx.header.key_type, g.grantee_key_type), (1, 2));
        assert!(g.ops.iter().all(|&op| agent_grants::offline(op) && r.grant_ops.contains(&op)));
        assert!(a.op.check(&tx.header, &changed).is_err());
    }
    // Other payments have normal body readback. An executed redemption
    // identifies the outcome only. Never expose the ticket or its signature.
    assert_eq!(custody_executed(0, wire, r, &a.tx_id, result).is_some(), code == 0x101b);
    if code == 0x101b {
        let free = TxOutcome { ru_used: 0, ..result };
        let excessive = TxOutcome { fee_paid: tx.header.max_fee.checked_add(1).unwrap(), ..result };
        for invalid in [free, excessive] {
            assert!(custody_executed(0, wire, r, &a.tx_id, invalid).is_none());
        }
    }
    if matches!(code, 0x1016 | 0x1018 | 0x101b) {
        assert!(send::ticket_payment(r, code, tx.op_version));
        assert!(tx_ops::read_indexed(wire, &a.tx_id, code, Some(&changed)).is_none());
        assert!(custody_executed(0, wire, &changed, &a.tx_id, result).is_none());
        let blank = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()),"signatures":[]});
        let o = blank.as_object().unwrap();
        assert!(draft::signed_bytes(o).is_err());
        for other in [&peer.rules(), &changed] {
            assert!(draft::signed_bytes_at(o, Some(other)).is_err());
        }
    }
    println!("GRANT_PROFILE|{label}|{}|{code:04X}|{}|{}", r.version, tx.op_version, h32(&a.tx_id));
}

// Vary one setting, leaving the request, the approval facts deadline
// and every other parameter as captured. The proof fails in step 1,
// but an appointment still decodes and fails its key check at step 5.
// A delegate can give up an appointment with its own key either way.
fn check_closed_gate(r: &Rules, a: &envelope::Admitted, wire: &[u8], height: u64) {
    use chain_tx::{
        codes::{self, Reject},
        wallet_delegates as wd,
    };
    let tx = &a.tx;
    let (code, version) = (tx.op_type, tx.op_version);
    let mut closed = r.clone();
    closed.approvals_contract = [0; 20];
    assert!(!approvals::prove_open(&closed));
    draft::check_op(r, code, version).unwrap();
    if code == approvals::APPROVAL_PROVE {
        assert!(approvals::prove_open(r));
        let refused = draft::check_op(&closed, code, version).unwrap_err();
        assert_eq!((refused.status, refused.code), (422, "not_admitted"));
        assert!(refused.message.starts_with("approvalsContract is zero"));
        let reason = envelope::admit(wire, &closed).expect_err("closed gate must refuse the proof");
        assert_eq!(reason, Reject::new(codes::UNKNOWN_VERSION));
        println!("CLOSED_PROOF|{code:04X}|{version}|{:04X}|{height}|{}", reason.code, h32(&a.tx_id));
    } else if matches!(tx.header.key_type, approvals::KEY_TYPE_CONTRACT | wd::KEY_TYPE_DELEGATE) {
        draft::check_op(&closed, code, version).unwrap();
        assert_eq!(&SignedTx::decode_admitted(wire, &closed).unwrap(), tx);
        let reason = envelope::admit(wire, &closed).expect_err("the contract must be enabled");
        assert_eq!(reason, Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        println!("CLOSED_KEY|{code:04X}|{version}|{:04X}|{height}|{}", reason.code, h32(&a.tx_id));
    } else if code == wd::WALLET_DELEGATE_RENOUNCE {
        draft::check_op(&closed, code, version).unwrap();
        assert_eq!(envelope::admit(wire, &closed).unwrap().tx_id, a.tx_id);
        println!("CLOSED_RENOUNCE|{code:04X}|{version}|{height}|{}", h32(&a.tx_id));
    }
}

// Cargo can run multiple suites in a log. A later passing suite cannot
// qualify the signed output from a failed or incomplete suite.
fn suites_passed(log: &str) -> bool {
    let mut pending = false;
    let mut completed = false;
    for line in log.lines() {
        if line.starts_with("SIGNED|") {
            pending = true;
        } else if pending && line.starts_with("test result:") {
            if !line.starts_with("test result: ok.") {
                return false;
            }
            completed = true;
            pending = false;
        } else if pending && line.starts_with("running ") {
            return false;
        }
    }
    completed && !pending
}

#[test]
fn each_signed_suite_needs_its_own_success() {
    let ok = "SIGNED|sample\ntest result: ok.\n";
    for no in ["SIGNED|sample\ntest result: FAILED.\n", "SIGNED|sample\nrunning 2 tests\n", "SIGNED|unfinished\n"] {
        assert!(!suites_passed(&format!("{ok}{no}")));
        assert!(!suites_passed(&format!("{no}running 1 test\n{ok}")));
    }
    assert!(suites_passed(&format!("{ok}running 1 test\n{ok}")));
    assert!(!suites_passed("test result: ok.\n"));
}

// paid_edges pairs the first accepted reservation with a refusal one
// unit below it. The wallet must recognize the same bound while leaving
// room for a change in state between drafting and execution.
fn minimum_work(log: &str, row: &str, a: &envelope::Admitted, result: &TxOutcome, len: usize) {
    let code = a.tx.op_type;
    let bound = a.tx.header.max_work;
    assert!(matches!(code, 0x0B07 | 0x0B08 | 0x0B15 | 0x0140 | 0x0142));
    assert_eq!((a.tx.op_version, result.code), (1, 0));
    let mut fields = row.split('|');
    assert_eq!(fields.next().unwrap(), format!("{code:04X}"));
    assert_eq!(fields.next().unwrap(), (bound - 1).to_string());
    assert_eq!(fields.next().unwrap(), bound.to_string());
    assert_eq!(fields.next().unwrap(), result.ru_used.to_string());
    let bytes = fields.next().unwrap().parse::<usize>().unwrap();
    assert_eq!(fields.next().unwrap(), result.fee_paid.to_string());
    let short = unhex32(fields.next().unwrap()).unwrap();
    assert_ne!(short, a.tx_id);
    assert_eq!(unhex32(fields.next().unwrap()).unwrap(), a.tx_id);
    assert!(fields.next().is_none());
    let err = chain_tx::Reject::header(chain_tx::codes::WORK_EXHAUSTED, 14);
    let refused = format!("REFUSED|{code:04X}|1|{:04X}|{}|{}", err.code, err.detail, h32(&short));
    let run = format!("RUN|{code:04X}|0000|{len}|{}|{bytes}|{}", result.ru_used, result.fee_paid);
    assert!(log.lines().any(|s| s == refused));
    assert!(log.lines().any(|s| s == run));
}

#[test]
fn read_signed_scenarios() {
    let Some(path) = std::env::var_os("SYNTHETIC_ACTION_LOG") else {
        println!("No synthetic executor log selected");
        return;
    };
    let log = std::fs::read_to_string(path).unwrap();
    let completed = suites_passed(&log);
    let clock = calendar();
    let boundary = clock.entries().last().unwrap().activation_slot;
    let latest = clock.rules_at(boundary).unwrap();
    let prior = clock.rules_at(boundary - 1).unwrap();
    let mut state = State::new();
    opening::people(&mut state, &Params::lone(latest.clone()), 63);
    let mut v = views_with(&state, None, clock.clone());
    v.network_id = actions::NET;
    let standard = v.schedule.clone();
    let mut counts = BTreeMap::new();
    let mut submissions = submission::Submissions::default();
    let mut proposals = proposals::Proposals::default();
    let mut issues = BTreeMap::new();
    let mut seen = 0;
    let has_context = log.lines().any(|s| s.starts_with("CONTEXT|"));
    // Earlier captures had the actual parameters in the context, but
    // no explicit label for the nonzero approvals address.
    let tagged = log
        .lines()
        .any(|s| s.starts_with("APPROVALS_PROFILE|") || (s.starts_with("CONTEXT|") && s.ends_with("|approvals")));
    let mut marker = None;
    let mut market_bound = None;
    let mut context = None;
    let mut results = log.lines().filter_map(|s| s.strip_prefix("SEEN|"));
    let mut rows = log.lines().peekable();
    while let Some(row) = rows.next() {
        if let Some(fields) = row.strip_prefix("MARKET_BOUND|") {
            assert!(market_bound.replace(fields).is_none());
        }
        if let Some(fields) = row.strip_prefix("NETWORK|") {
            if has_context {
                proposals.decision(fields);
            }
        }
        if let Some(fields) = row.strip_prefix("APPROVALS_PROFILE|") {
            assert!(marker.replace(fields).is_none());
        }
        if let Some(fields) = row.strip_prefix("CONTEXT|") {
            assert!(context.replace(fields).is_none());
        }
        let Some(line) = row.strip_prefix("SIGNED|") else { continue };
        let mut it = line.split('|');
        let wire = unhex(it.next().unwrap()).unwrap();
        let id = unhex32(it.next().unwrap()).unwrap();
        let result = TxOutcome {
            code: it.next().unwrap().parse().unwrap(),
            detail: it.next().unwrap().parse().unwrap(),
            ru_used: it.next().unwrap().parse().unwrap(),
            fee_paid: it.next().unwrap().parse().unwrap(),
        };
        let time: u64 = it.next().unwrap().parse().unwrap();
        assert!(it.next().is_none());
        v.schedule = standard.clone();
        v.network_id = actions::NET;
        let (height, profile) = if has_context {
            read_context(context.take().unwrap(), &id, &mut v, time)
        } else {
            (clock.slot_at_ms(time).unwrap(), "trial")
        };
        let slot = v.schedule.slot_at_ms(time).unwrap();
        let r = v.schedule.rules_at(slot).unwrap();
        let other = if slot < boundary { latest } else { prior };
        let a = envelope::admit(&wire, r).unwrap_or_else(|e| panic!("{id:x?} at {slot} v{} {e:?}", r.version));
        let tx = &a.tx;
        let code = tx.op_type;
        let form = (code, tx.op_version);
        assert_eq!(a.tx_id, id);
        assert_eq!(tx.network_id, v.network_id);
        let previous_model = tx.header.rule_version != r.version;
        if previous_model {
            assert_eq!((profile, form, height, time), ("mandate", (0x1001, 1), 100, 1_800_000_000_000));
            assert_eq!((tx.header.rule_version, r.version, result.code), (19, 20, 0));
            assert_eq!((tx.header.key_id, tx.header.principal), (opening::addr(3), ZERO32));
            assert!(r.accepts_rule_version(19) && r.model_panel.is_none() && actions::active(r));
            assert!(tx.action_registry(r).is_none());
            let chain_tx::ops::Op::ModelRegister(model) = &a.op else { panic!("expected the plain model") };
            assert!(model.audit_ref.is_empty());
            assert_eq!(model.files_root, [4; 32]);
        }
        if profile == "first-chain" {
            first_chain::check(&wire, tx, r, latest);
            println!("FIRST_CHAIN_READ|{code:04X}|{}|{height}|{slot}|{}", tx.op_version, h32(&id));
        } else if profile == "registered-bridge" {
            let name = registered_bridge::label(&v.schedule);
            assert!(tx.action_registry(r).is_some());
            assert!(envelope::admit(&wire, latest).is_err());
            println!("REGISTERED_BRIDGE_READ|{name}|{code:04X}|{}|{height}|{slot}|{}", tx.op_version, h32(&id));
        } else if profile == "mandate" && first_chain::prior_slot(&v.schedule) {
            assert_eq!(tx.header.rule_version, 19);
            assert!(envelope::admit(&wire, latest).is_err());
            println!("FIRST_CHAIN_PRIOR|{code:04X}|{}|{height}|{slot}|{}", tx.op_version, h32(&id));
        } else if profile == "mandate" && chain_tx::r19_bridge::prior_mirror_exit(code, r) {
            registered_bridge::check_exit(&v.schedule, height, time, tx, result.code);
            assert!(envelope::admit(&wire, latest).is_err());
            println!("MIRROR_EXIT|{code:04X}|1|{height}|{slot}|{}", h32(&id));
        } else if profile == "mandate" && v.schedule.entries().last().unwrap().rule_version == SWITCH {
            assert_eq!(r.version, SWITCH);
            let expected = match (form, height) {
                ((0x1018, 1), 100) | ((0x140a, 1), 111 | 113) | ((0x1414, 1), 116) => 0,
                ((0x1413, 1), 115) => chain_tx::codes::WORK_RETIRED,
                _ => panic!("unexpected retirement request {code:04X}"),
            };
            assert_eq!(result.code, expected);
            assert_eq!(slot, 195_840);
            assert!(envelope::admit(&wire, v.schedule.rules_at(slot - 1).unwrap()).is_err());
            println!("FIRST_CHAIN_SWITCH|{code:04X}|1|{height}|{slot}|{}", h32(&id));
        }
        if let Some(profile) = agent_grants::profile(r) {
            check_grant_profile(profile, r, &a, &wire, result);
        }
        let open = r.approvals_contract != [0; 20];
        if tagged {
            assert_eq!(profile == "approvals", open);
            assert_eq!(marker.is_some(), open);
        }
        if open {
            assert_eq!(r.network_id, actions::NET);
            assert_eq!(clock.rules_at(slot).unwrap().approvals_contract, [0; 20]);
            assert_eq!(r.approvals_contract, approvals::APPROVALS_CONTRACT);
            assert!(approvals::gate_open(r));
            let fields = format!(
                "{code:04X}|{}|{:04X}|{}|{height}|{}|{}|{}",
                tx.op_version,
                result.code,
                chain_tx::hash::hex(&id),
                r.version,
                chain_tx::hash::hex(&r.approvals_contract),
                r.approval_facts_until
            );
            if tagged {
                assert_eq!(marker.take().unwrap(), fields);
                println!("APPROVALS_READ|{fields}");
            } else {
                println!("APPROVALS_LEGACY|{fields}");
            }
            check_closed_gate(r, &a, &wire, height);
        }
        assert!(tx.encode().unwrap() == wire);
        assert!(result.fee_paid > 0 && result.fee_paid <= tx.header.max_fee);
        assert!(result.ru_used > 0 && result.ru_used <= tx.header.max_work);
        // A newer clock can still admit an older unchanged operation. A
        // newer request on the preceding clock must always be refused.
        let carried = envelope::admit(&wire, other);
        if slot < boundary && tx.network_id == actions::NET && matches!(code, 0x0D01 | 0x0D02) {
            assert!(carried.is_ok(), "unchanged external input under the newer clock");
        }
        if let Ok(carried) = carried {
            assert!(slot < boundary && tx.network_id == actions::NET);
            assert!(other.accepts_rule_version(r.version) && other.accepts_op(code, tx.op_version));
            assert_eq!(carried.tx_id, id);
            assert!(carried.tx.encode().unwrap() == wire);
            println!("CARRIED|{code:04X}|{}|{}", tx.op_version, h32(&id));
        }
        envelope::check_window(&tx.header, time).unwrap();
        if has_context {
            assert_eq!(
                results.next().unwrap(),
                format!(
                    "{code:04X}|{}|{:04X}|{}|{}|{height}",
                    tx.op_version,
                    result.code,
                    chain_tx::hash::hex(&id),
                    result.fee_paid
                )
            );
            let block = chain_exec::Block { height, time_ms: time };
            let (checked, _) = chain_exec::tx::admit_signed_at(&v.head.state, &wire, r, &block, &Native)
                .unwrap_or_else(|e| panic!("{code:04x} at height {height} v{} {e:?}", r.version));
            assert_eq!(checked.tx_id, id);
        }
        if tx.header.key_type == 1 {
            let first = tx.signatures.first().unwrap();
            let signer = chain_tx::sig::wallet_signer(&Native, &id, first.key_type, &first.sig, &first.proof).unwrap();
            assert_eq!(address_word(&signer), tx.header.key_id);
        }
        let signing_rules = previous_model.then(|| opening::mandate_rules(19));
        let typed = check_wallet(tx, signing_rules.as_ref().unwrap_or(r), &wire, &id);
        if previous_model {
            assert_eq!(send::draft_data(tx, r).unwrap(), typed);
            check_split(tx, r, &wire);
        }
        v.head.at = Point {
            height: height - 1,
            slot: slot - 1,
            root: [29; 32],
            time_ms: v.schedule.slot_start_ms(slot - 1).unwrap(),
        };
        v.made_ms = time;
        // The executor can move a synthetic timer partway through a
        // slot. The API checks the start of the slot, even for those
        // requests. Verify that distinction without changing the clock.
        if has_context {
            let tau = v.schedule.slot_start_ms(slot).unwrap();
            let precheck = draft::precheck(&v, &wire);
            match envelope::check_window(&tx.header, tau) {
                Ok(()) => {
                    let admitted = precheck.unwrap_or_else(|e| panic!("precheck {code:04X} at {height}: {e:?}"));
                    assert_eq!(admitted.tx_id, id);
                    assert_eq!(&admitted.tx, tx);
                }
                Err(reject) => {
                    let e = precheck.expect_err("wrong window must fail precheck");
                    assert_eq!((e.status, e.code), (422, "inadmissible"));
                    assert_eq!(e.message, draft::reject_error(reject, "").message);
                    println!("EARLY_REVIEW|{code:04X}|{}|{:04X}|{}", tx.op_version, reject.code, h32(&id));
                    if matches!(form, (0x0D0A | 0x0D0B, 1)) && result.code == 0 {
                        submission::next_slot(&v, &a, &wire);
                    }
                }
            }
        }
        let count = counts.entry(form).or_insert([0usize; 5]);
        seen += 1;
        count[0] += 1;
        count[1] += usize::from(result.code == 0);
        let unsigned = h(&tx.unsigned_bytes().unwrap());
        let blank = json!({"unsigned":unsigned,"signatures":[]});
        // A voted opening signs its counting plan. Check both wallet
        // surfaces against the quote at the captured fee rates.
        let market = (form == (0x1103, 4)).then(|| {
            let rates = chain_node::read::fee_rules_of(r).unwrap();
            chain_exec::fees::base_fees_of(&v.head.state, &rates).unwrap()
        });
        let fees = market.as_deref();
        let mut funding = J::Null;
        match crate::api_mode::policy::describe(&v, blank.as_object().unwrap(), fees) {
            Ok(description) => {
                assert_eq!(description["typedData"], typed);
                assert_eq!(description["txId"], h32(&id));
                assert_eq!(description["ready"], false);
                assert_eq!(description["submit"], json!([]));
                if market.is_some() {
                    use chain_tx::champion_lifecycle::voted;
                    let body = voted::Body::parse(&tx.body).unwrap();
                    funding = description["championFunding"].clone();
                    if body.phase == voted::OPEN {
                        assert_eq!(funding["plan"], h32(&body.plan));
                        assert!(funding["prepaid"].as_str().unwrap().parse::<u128>().unwrap() > 0);
                        assert!(funding["liquidity"].as_str().unwrap().parse::<u128>().unwrap() > 0);
                        println!(
                            "COUNTING_PLAN|{}|{}|{}|{}",
                            h32(&id),
                            h32(&body.plan),
                            funding["prepaid"],
                            funding["liquidity"]
                        );
                    } else {
                        assert_eq!(funding, J::Null);
                    }
                }
                count[2] += 1;
            }
            Err(e) => {
                println!("GAP_INPUT|{code:04X}|describe|{:04X}|{}|{}", result.code, h32(&id), e.message);
                issues.entry((form, "describe")).or_insert(e.message);
            }
        }
        // A sole wallet signer also goes through the gathered-signature
        // view. This view does not collect group keys, contract approvals
        // or the separate signature of a merge source.
        let mut wallet_review = None;
        if tx.header.key_type == 1 && tx.signatures.len() == 1 {
            let signed = json!({"unsigned":unsigned,"signatures":[h(&tx.signatures[0].sig)]});
            let reviewed = crate::api_mode::policy::describe(&v, signed.as_object().unwrap(), fees)
                .unwrap_or_else(|e| panic!("signed {code:04x}: {e:?}"));
            assert_eq!(reviewed["typedData"], typed);
            assert_eq!(reviewed["txId"], h32(&id));
            assert_eq!(reviewed["championFunding"], funding);
            if has_context && actions::active(r) {
                match form {
                    (0x0702, 1) => mixed::mixed_request(&v, &a, result, &reviewed),
                    (0x010B, 1) => cancel::cancel(&v, &a, result, &reviewed),
                    _ => {}
                }
            }
            if result.code == 0 && !reviewed["ready"].as_bool().unwrap() {
                println!(
                    "REVIEW_WAIT|{code:04X}|{}|{}|{}|{}|{}|{}|{}|{}",
                    tx.op_version,
                    h32(&id),
                    reviewed["complete"],
                    reviewed["window"]["state"],
                    reviewed["nonce"]["state"],
                    reviewed["workOk"],
                    reviewed["admission"]["code"],
                    reviewed["effect"]["fails"]["code"]
                );
            }
            let reply = json!({"unsigned":unsigned,"signatures":reviewed["submit"]});
            let submitted = draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap();
            assert!(submitted == wire, "wallet review changed the signed item {code:04X}");
            println!("SIGNED_REVIEW|{code:04X}|{}|{}", tx.op_version, h32(&id));
            wallet_review = Some(reviewed);
        }
        let mut input = draft_input(tx, &typed);
        // full_book::measured_batch signs pairs one unit apart, at the
        // cost of executing both fills. Admission cannot see the owner
        // checks or the children read during execution.
        let batch = form == (0x1421, 1)
            && matches!(tx.header.max_work, 812_699 | 812_700 | 881_699 | 881_700 | 977_699 | 977_700);
        let below_margin = batch && tx.header.max_work < 962_500;
        if batch {
            assert!(actions::active(r));
            assert_eq!(tx.header.key_id, opening::addr(5));
            assert_eq!(tx.header.principal, opening::person(5));
            let limit = tx.header.max_work;
            let exact = limit + limit % 2;
            let code = if limit < exact { chain_tx::codes::WORK_EXHAUSTED } else { 0 };
            assert_eq!((result.code, result.detail, result.ru_used), (code, 0, limit));
            let bound = chain_tx::work::admission_bound(&a.op, &tx.signatures, r, false).unwrap();
            assert_eq!(bound, 812_500);
            let quote = draft::least_max_work(bound, r.max_tx_work).unwrap();
            assert_eq!(quote, 962_500);
            assert_eq!(below_margin, limit < quote);
            if has_context {
                let block = chain_exec::Block { height, time_ms: time };
                let (_, paid) = submission::execute(&v.head.state, block, r, &wire);
                assert_eq!((paid.code, paid.detail, paid.ru_used), (code, 0, limit));
                assert_eq!(paid.fee.unwrap().charge, result.fee_paid);
            }
            println!("BATCH_CEILING|1421|1|{bound}|{quote}|{limit}|{exact}|{}", h32(&id));
        }
        let mirror = rows.peek().and_then(|s| s.strip_prefix("MIRROR|"));
        let priced = prices::check(&v, &a, result, profile, market_bound.take(), mirror);
        let minimum = if priced {
            true
        } else if let Some(probe) = rows.peek().and_then(|s| s.strip_prefix("WORK-BOUND|")) {
            minimum_work(&log, probe, &a, &result, wire.len());
            true
        } else if matches!(form, (0x1408 | 0x1431, 2) | (0x1803 | 0x1809, 1)) && tx.header.max_work != r.max_tx_work {
            // public_mint, machine::schedules and roles::issued sign at
            // step 9's bound after checking the refusal one unit below it.
            assert_eq!(result.code, 0);
            let stored = chain_exec::tx::stored_for_admission(&v.head.state, &a.op, &tx.header.principal).unwrap();
            let exact =
                chain_tx::work::admission_bound_for_header(&a.op, &tx.signatures, r, false, &stored, &tx.header);
            assert_eq!(exact, Some(tx.header.max_work));
            true
        } else {
            false
        };
        // The old reservation covered a balance alone. Execution could
        // charge for exhausting it without returning the locked money.
        let prior_refund = r.version == 19 && form == (0x0B08, 1) && tx.header.max_work == 131_950;
        if prior_refund {
            assert_eq!(result.code, chain_tx::codes::WORK_EXHAUSTED);
            assert_eq!(result.fee_paid, 2_578_400_000_000_000);
        }
        // A plain model can retain its existing signature. Recreate it
        // on its signing clock. The active draft must select a new ID.
        let previous = signing_rules.map(|before| {
            let current = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
            check_review(&v, &current);
            let mut new = tx.clone();
            new.signatures.clear();
            new.header.rule_version = r.version;
            let next = new.tx_id().unwrap();
            assert_ne!(next, id);
            assert_eq!(current["txId"], h32(&next));
            assert_eq!(current["unsigned"], h(&new.unsigned_bytes().unwrap()));
            assert!(draft::precheck(&v, &new.encode().unwrap()).is_err());
            assert_eq!(envelope::admit(&wire, &before).unwrap().tx_id, id);
            let mut old = views_with(&v.head.state, None, calendar().clone().map_rule_sets(|_| before.clone()));
            old.network_id = before.network_id;
            old.head.at = v.head.at;
            old.made_ms = v.made_ms;
            println!("MODEL_CARRY|1001|1|19|20|{height}|{}|{}", h32(&id), h32(&next));
            old
        });
        match draft::build_draft(previous.as_ref().unwrap_or(&v), input.as_object().unwrap(), fees) {
            Ok(made) => {
                assert!(!minimum && !prior_refund && !below_margin, "the client reservation includes a work margin");
                assert_eq!(made["typedData"], typed, "{code:04x}");
                assert_eq!(made["txId"], h32(&id));
                assert_eq!(made["unsigned"], unsigned);
                assert_eq!(made["championFunding"], funding);
                if has_context {
                    submissions.record(&v, &a, &made, &wire, result, wallet_review.as_ref());
                    proposals.record(&v, &a, &made, result.code);
                }
                count[3] += 1;
            }
            // These charged failures are deliberate. A wallet with the
            // same state must warn before the signer incurs the charge.
            Err(e)
                if code == 0x0103
                    && matches!(result.code, chain_tx::codes::HANDLE_TAKEN | chain_tx::codes::HANDLE_RESERVED) =>
            {
                assert_eq!((e.status, e.code), (422, "inadmissible"));
                let name = chain_tx::codes::name(result.code);
                assert!(e.message.starts_with(&format!("0x{:04X} {name}, detail {}", result.code, result.detail)));
                println!("DRAFT_REFUSED|{code:04X}|{}|{:04X}|{}", tx.op_version, result.code, h32(&id));
            }
            Err(e)
                if minimum
                    || below_margin
                    || prior_refund
                    || (code == 0x0904 && result.code == chain_tx::codes::WORK_EXHAUSTED) =>
            {
                assert_eq!((e.status, e.code), (400, "bad_request"));
                input.as_object_mut().unwrap().remove("maxWork");
                let suggested = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
                let next = suggested["fee"]["maxWork"].as_str().unwrap().parse::<u64>().unwrap();
                assert!(next > tx.header.max_work);
                if below_margin {
                    assert_eq!(next, 962_500);
                }
                if minimum || (below_margin && result.code == 0) {
                    if minimum {
                        let room = draft::draft_room(&a.op, r).unwrap();
                        assert_eq!(next, draft::least_max_work_with(tx.header.max_work, room, r.max_tx_work).unwrap());
                    }
                    check_review(&v, &suggested);
                    input["maxWork"] = json!(next.to_string());
                    let repeated = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
                    assert_eq!(suggested["unsigned"], repeated["unsigned"]);
                    if has_context && completed {
                        if priced {
                            prices::quote(&v, &a, &suggested, next);
                        } else if profile == "first-chain" {
                            first_chain::unsigned_margin(&v, &a, &suggested, next, result);
                        } else {
                            assert_eq!(tx.network_id, actions::NET, "only the synthetic clock signs another request");
                            submission::with_margin(&v, &a, &suggested, next, result);
                        }
                    }
                    println!("WALLET_MARGIN|{code:04X}|{}|{next}|{}", tx.header.max_work, h32(&id));
                } else {
                    assert_eq!(tx.header.max_work, result.ru_used);
                    if prior_refund {
                        assert_eq!(next, 332_200);
                        println!("PRIOR_REFUND|{}|{next}|{}|{}", tx.header.max_work, result.fee_paid, h32(&id));
                    }
                }
                assert!(e.message.starts_with(&format!(
                    "maxWork {} is too low: this transaction needs at least {next}.",
                    tx.header.max_work
                )));
                assert_eq!(suggested["typedData"]["message"]["body"], typed["message"]["body"]);
                assert_ne!(suggested["txId"], h32(&id));
                println!("DRAFT_REFUSED|{code:04X}|{}|{:04X}|{}", tx.op_version, result.code, h32(&id));
            }
            Err(e) => {
                println!("GAP_INPUT|{code:04X}|draft|{:04X}|{}|{}", result.code, h32(&id), e.message);
                issues.entry((form, "draft")).or_insert(e.message);
            }
        }
        if form == (0x1411, 2) && profile == "mandate" && first_chain::prior_slot(&v.schedule) {
            // The historical explorer did not index this class revision.
            // Keep the signed wallet review distinct from the missing index.
            assert_eq!((r.version, height, slot, result.code), (19, 54_715, 54_715, 0));
            assert_eq!(typed["primaryType"], "ClassAdd2");
            let review = wallet_review.as_ref().unwrap();
            assert_eq!(review["ready"], true);
            assert_eq!(review["complete"], true);
            assert_eq!(review["txId"], h32(&id));
            assert!(tx_ops::read_indexed(&wire, &id, code, Some(r)).is_none());
            assert!(tx_ops::read_indexed(&wire, &id, code, None).is_none());
            println!("PRIOR_UNINDEXED|1411|2|{height}|{slot}|{}", h32(&id));
        } else if matches!(code,0x0b10..=0x0b18 | 0x1006 | 0x1014|0x101b|0x1420|0x1421|0x1464..=0x1466|0x1501..=0x1504)
        {
            crate::api_mode::txs::check_executed_row(&wire, &id, r, result, time);
            count[4] += 1;
        } else {
            match tx_ops::read_indexed(&wire, &id, code, Some(r)) {
                Some((Some(op), signers)) => {
                    assert_eq!(signers, tx_ops::signers_of(tx));
                    if chain_tx::beyond::DIRECT.contains(&code)
                        || chain_tx::beyond::VERSIONS.contains(&form)
                        || actions::HIGH_FILLS.contains(&form)
                    {
                        assert_eq!(op.fields["detailsOmitted"], true);
                        assert!(!op.fields.contains_key("auth"));
                        for (k, value) in &op.fields {
                            if k != "detailsOmitted" {
                                assert_eq!(value, &typed["message"]["body"][k]);
                            }
                        }
                        if actions::HIGH_FILLS.contains(&form) {
                            assert_eq!(op.fields["minHigh"], typed["message"]["body"]["minHigh"]);
                        }
                    }
                    assert!(tx_ops::read_indexed(&wire, &ZERO32, code, Some(r)).is_none());
                    count[4] += 1;
                }
                _ => {
                    issues.entry((form, "index")).or_insert("no fields".into());
                }
            }
        }
        println!(
            "SIGNED_READ|{code:04X}|{}|{}|{:04X}|{}|{}|{}",
            tx.op_version,
            h32(&id),
            result.code,
            result.detail,
            result.ru_used,
            result.fee_paid
        );
    }
    assert!(context.is_none());
    assert!(market_bound.is_none());
    assert!(marker.is_none());
    assert!(seen > 0);
    assert_eq!(seen, log.lines().filter(|line| line.starts_with("SEEN|")).count());
    if has_context {
        // A focused executor capture can cover one family. When
        // every form is present require positive evidence for every
        // one and for the separate proposal catalogue.
        if counts.len() == latest.ops.len() {
            submissions.require_catalogue(latest);
            proposals.require_catalogue(latest);
        }
        submissions.report(counts.len());
        proposals.report();
    }
    for ((op, v), [all, ok, review, drafted, indexed]) in counts {
        println!("READBACK|{op:04X}|{v}|{all}|{ok}|{review}|{drafted}|{indexed}");
    }
    for (((op, v), stage), e) in &issues {
        println!("GAP|{op:04X}|{v}|{stage}|{e}");
    }
    assert!(issues.is_empty());
    assert!(completed, "Only a completed executor run qualifies.");
}
