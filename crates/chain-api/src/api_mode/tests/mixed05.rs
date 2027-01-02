//! Isolated mixed draft contract, no listener, no signature or submission.
//! 163 oracle uses the same envelopes and rates. This state has no grants or
//! delegated keys. We compare roots with this test's selected view only.
use super::*;
use chain_econ::fees::{KIND_BYTES, KIND_RU, SECTION_TXS};
use chain_exec::decisions::{entry_status, phase, status, CREDIT_TDH, NATIVE, SCOPE_DECISION};
use chain_exec::typed::{
    AuthorEntries, Decision, DecisionEntryAt, Entry as DecisionItem, FeeMarket, Vote, VoteAt, VoterBudget,
};
use chain_state::keys::HolderKind;
use chain_tx::envelope::SignedTx;
use chain_tx::header::TxHeader;
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::mixed::{MIXED_REQUEST, VERSION};
use chain_tx::schema::{mixed_registry, Reader};
use chain_tx::wave_ops::DecisionConfig;

// Paired source projection changes only this expectation in this file.
const EXPECT_MIXED: bool = true;
const OWNER: B32 = [0xa1; 32];
const DIRECT: [u8; 20] = [0xa1; 20];
const D_ID: B32 = [0xd1; 32];
const RATE_BYTE: u128 = 1_600_000_000_000;
const RATE_WORK: u128 = 16_000_000_000;
const MAX_NETWORK: u64 = 6_150_000;
const DESKTOP: u64 = 6_000_000;
const BASE4: u64 = 1_559_100;
const CLIENT4: u64 = 2_487_100;
const TURN: u64 = 20_500;
const MOMENT: u64 = 1_800_000_000_000;

fn rules19() -> Rules {
    let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(values) = chain_tx::versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
    }
    assert!(r.joint_19());
    assert_eq!(r.accepts_op(MIXED_REQUEST, VERSION), EXPECT_MIXED);
    assert!(r.accepts_op(0x0701, 1) && r.accepts_op(0x0606, 1));
    assert_eq!((r.max_tx_bytes, r.max_tx_work, r.max_votes_per_voter), (4096, MAX_NETWORK, 248));
    r
}

fn vote_state(s: &mut State, n: u32) {
    // The first two targets have no vote. Other rows exercise the count
    // lookup (not a simulation of the prior events or their eligibility).
    let config = DecisionConfig {
        kind: 1,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -1_000_000,
        max_vote: 1_000_000,
        first_result: MOMENT + 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    let d = Decision {
        wave_id: [0x33; 32],
        config_version: 1,
        status: status::PUBLISHED,
        frozen: true,
        origin: NATIVE,
        config,
        next_result_time: MOMENT + 86_400_000,
        phase: phase::OPEN,
        active_entries: n + 2,
        ..Decision::default()
    };
    typed::put(s, &keys::decision(&D_ID), &d).unwrap();
    for i in 0..n + 2 {
        let mut id = [0xe0; 32];
        let mut author = [0xa9; 32];
        if i < 2 {
            id = [0xe1 + i as u8; 32];
        } else {
            id[..4].copy_from_slice(&i.to_be_bytes());
            author[..4].copy_from_slice(&i.to_be_bytes());
        }
        let e = DecisionItem {
            decision_id: D_ID,
            author,
            version: 1,
            origin: NATIVE,
            manifest_hash: [0x4d; 32],
            status: entry_status::ACTIVE,
            list_index: i,
            total: if i < 2 { 0 } else { 1 },
            t_last: MOMENT - 1_000,
            created_ms: MOMENT - 1_000,
            ..DecisionItem::default()
        };
        typed::put(s, &keys::entry(&id), &e).unwrap();
        typed::put(s, &keys::decision_entry_at(&D_ID, i), &DecisionEntryAt { entry_id: id }).unwrap();
        typed::put(s, &keys::author_entries(&D_ID, &author), &AuthorEntries { active: if i < 2 { 2 } else { 1 } })
            .unwrap();
        if i >= 2 {
            typed::put(s, &keys::vote(&OWNER, &D_ID, &id), &Vote { value: 1, updated_height: 8, index: i - 2 })
                .unwrap();
            typed::put(s, &keys::vote_at(&OWNER, &D_ID, i - 2), &VoteAt { entry_id: id }).unwrap();
        }
    }
    if n > 0 {
        typed::put(
            s,
            &keys::voter_budget(&OWNER, &D_ID),
            &VoterBudget { active_votes: n, spent: n.into(), peak: n.into(), ..VoterBudget::default() },
        )
        .unwrap();
    }
}

fn view(n: u32, root: B32, mult: u128) -> Views {
    let rules = rules19();
    let net = NETWORK_ID_CHAIN_1;
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 3, next: 3, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    identity(&mut s, &OWNER, &[DIRECT], "alice_1");
    records::write(&mut s, &keys::receivable(&DIRECT), vec![]).unwrap();
    for target in [[0xb1; 32], [0xb2; 32]] {
        typed::put(
            &mut s,
            &keys::principal(&target),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() },
        )
        .unwrap();
    }
    chain_exec::money::credit(&mut s, HolderKind::Principal, &OWNER, &rules.currency_asset, 10u128.pow(27)).unwrap();
    vote_state(&mut s, n);
    let fr = chain_node::read::fee_rules_of(&rules).unwrap();
    let initial = chain_exec::fees::base_fees_of(&s, &fr).unwrap();
    assert_eq!(fr.txs_base_fees(&initial).unwrap(), (RATE_BYTE, RATE_WORK));
    for &(id, ref res) in fr.resources() {
        if res.section_id != SECTION_TXS {
            continue;
        }
        let rate = match res.kind {
            KIND_BYTES => RATE_BYTE,
            KIND_RU => RATE_WORK,
            _ => continue,
        };
        typed::put(&mut s, &keys::fee_market(id), &FeeMarket { base_fee: rate * mult }).unwrap();
    }
    let start = MOMENT - 10 * u64::from(rules.slot_ms);
    let sched =
        Schedule::new(vec![Entry::new(1, Rules::v1(net).params(), 0, start)], net).map_rule_sets(|_| rules.clone());
    let side = |height, root| Side {
        state: s.fork(),
        binding: None,
        at: Point { height, slot: height, root, time_ms: sched.slot_start_ms(height).unwrap() },
    };
    Views {
        head: side(9, root),
        finalized: side(8, [8; 32]),
        network_id: net,
        above: vec![],
        made_ms: sched.slot_start_ms(9).unwrap(),
        schedule: Arc::new(sched),
    }
}

// Encode precisely the direct body, independently of the mixed registry.
// Existing Art ID from 163. Vote index 1 is the stale-version control.
fn parts(five: bool, last_prior: u64, duplicate: bool) -> Vec<(u16, Vec<u8>)> {
    let mut rep = vec![1, 1];
    rep.extend([0xb1; 32]);
    rep.extend(node_api::hex::parse32("0xed34c09054688ddbbd73af85730b954bc123fee11e0687271c0f03d27ba9c951").unwrap());
    rep.extend(3u32.to_be_bytes());
    rep.extend(b"Art");
    rep.extend(1i64.to_be_bytes());
    rep.extend(0u64.to_be_bytes());
    let mut nic = vec![2, 1];
    nic.extend([0xb1; 32]);
    nic.extend([0; 36]);
    nic.extend((-1i64).to_be_bytes());
    nic.extend(0u64.to_be_bytes());
    if duplicate {
        nic = rep.clone();
    }
    let vote = |id: u8, value: i64, prior: u64| {
        let mut v = D_ID.to_vec();
        v.extend(1u32.to_be_bytes());
        v.extend([id; 32]);
        v.extend(value.to_be_bytes());
        v.extend(prior.to_be_bytes());
        v.push(1);
        v
    };
    let mut rows =
        vec![(0x0701, rep.clone()), (0x0701, nic), (0x0606, vote(0xe1, 1, 0)), (0x0606, vote(0xe2, 2, last_prior))];
    if five {
        rep[2..34].fill(0xb2);
        rows.push((0x0701, rep));
    }
    rows
}

fn draft_input(parts: &[(u16, Vec<u8>)]) -> (J, Vec<u8>) {
    let mut ce = (parts.len() as u32).to_be_bytes().to_vec();
    let mut entries = Vec::new();
    for (code, raw) in parts {
        ce.extend(code.to_be_bytes());
        ce.extend(1u16.to_be_bytes());
        ce.extend((raw.len() as u32).to_be_bytes());
        ce.extend(raw);
        entries.push(json!({"opType":code,"opVersion":1,"body":h(raw)}));
    }
    (
        json!({"opType":MIXED_REQUEST,"opVersion":1,"principal":h32(&OWNER),
        "signer":h(&DIRECT),"body":{"entries":entries}}),
        ce,
    )
}

fn refused(hub: &Hub, request: &J) -> u16 {
    let reply = post(hub, "/v1/draft", request);
    let row = reply.json();
    assert!(matches!(reply.status, 400 | 422 | 503), "unexpected {} {:?}", reply.status, row.get("error"));
    assert!(row.get("data").is_none() && row["error"]["code"].is_string());
    reply.status
}

// Independent review boundary for the selected view. A fee projection is
// never a simulation. A second read stamp cannot move the priced parent.
fn same_context(v: &Views, row: &J) -> bool {
    let read = &row["read"];
    let d = &row["data"];
    let x = &d["mixed"];
    let at = &v.head.at;
    let Some(r) = v.schedule.rules_at(at.slot + 1) else { return false };
    let (app, registration) = v.head.state.roots();
    let fr = chain_node::read::fee_rules_of(r).unwrap();
    let market = chain_exec::fees::base_fees_of(&v.head.state, &fr).unwrap();
    let (byte, work) = fr.txs_base_fees(&market).unwrap();
    read["at"] == "head"
        && read["root"] == h32(&at.root)
        && read["height"] == at.height
        && read["headHeight"] == at.height
        && read["network"] == h32(&v.network_id)
        && read["time"] == at.time_ms
        && read["slot"] == at.slot
        && d["readAt"] == at.height
        && x["blockRoot"] == read["root"]
        && x["height"] == at.height
        && x["slot"] == at.slot
        && x["time"] == at.time_ms
        && x["ruleVersion"] == r.version
        && x["appRoot"] == h32(&app)
        && x["registrationRoot"] == h32(&registration)
        && x["feeAsset"] == h32(&r.currency_asset)
        && x["basePerByte"] == byte.to_string()
        && x["basePerWork"] == work.to_string()
        && x["simulationAvailable"] == false
}

fn unsigned_projection(data: &J, request: &J, body: &[u8], max_work: u64, max_fee: u128) {
    let raw = data["unsigned"].as_str().unwrap().strip_prefix("0x").unwrap();
    assert!(raw.is_ascii() && raw.len() == 2 * (181 + body.len()));
    let wire: Vec<u8> = (0..raw.len()).step_by(2).map(|n| u8::from_str_radix(&raw[n..n + 2], 16).unwrap()).collect();
    let mut rd = Reader::new(&wire);
    assert_eq!((rd.u16().unwrap(), rd.u16().unwrap()), (0x4001, 1));
    assert_eq!(rd.b32().unwrap(), NETWORK_ID_CHAIN_1);
    let header = TxHeader::decode(&mut rd).unwrap();
    assert_eq!(
        (header.rule_version, header.principal, header.key_type, header.key_id),
        (19, OWNER, 1, address_word(&DIRECT))
    );
    assert_eq!(
        (header.nonce_lane, header.nonce, header.fee_mode, header.sponsor_ref, header.auth_ref),
        (0, 0, 3, ZERO32, ZERO32)
    );
    let tip = request.get("tipPerRu").map_or(0, |v| v.as_str().unwrap().parse::<u128>().unwrap());
    assert_eq!((header.max_work, header.max_fee, header.tip_per_ru), (max_work, max_fee, tip));
    assert!(header.not_before <= MOMENT && MOMENT < header.expires_at);
    assert_eq!((rd.u16().unwrap(), rd.u16().unwrap()), (MIXED_REQUEST, VERSION));
    assert_eq!(&wire[rd.position()..], body);
    let value = mixed_registry().decode_body("MixedRequestBody", &mut rd).unwrap();
    rd.finish().unwrap();
    let tx = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header,
        op_type: MIXED_REQUEST,
        op_version: VERSION,
        body: value,
        signatures: vec![],
    };
    assert_eq!(tx.unsigned_bytes().unwrap(), wire);
    assert_eq!(data["txId"], h32(&tx.tx_id().unwrap()));
    assert_eq!(data["envelope"]["networkId"], h32(&tx.network_id));
    assert_eq!(data["envelope"]["header"], super::super::draft::header_json(&tx.header));
    assert_eq!(data["signatures"], json!([{"keyType":1,"role":0,"signer":h(&DIRECT)}]));
    assert_eq!(data["feePayer"], json!({"kind":"identity","account":h32(&OWNER)}));
    assert_eq!(data["walletPolicy"], false);
    assert!(data["sponsorApproval"].is_null());
    let typed = &data["typedData"];
    assert_eq!(typed["domain"]["salt"], h32(&tx.network_id));
    assert_eq!(typed["primaryType"], "MixedRequest");
    assert_eq!(typed["message"]["body"], request["body"]);
    assert_eq!(typed["message"]["header"]["maxWork"], max_work.to_string());
    assert_eq!(typed["message"]["header"]["maxFee"], max_fee.to_string());
    assert_eq!(
        typed["types"]["MixedRequestItem"],
        json!([
        {"name":"opType","type":"uint16"},{"name":"opVersion","type":"uint16"},{"name":"body","type":"bytes"}])
    );
}

// Explicit terms from stack163, independent of the proposed work helper.
// Two nonzero votes, same decision. Second sees one additional possible
// active vote. No savings for a shared walk. Each prefix saturates at 248.
fn estimate(n: u32, five: bool) -> (u64, u64) {
    let per = |n: u32| u64::from(n.min(248) + (n + 1).min(248));
    let common = 90_000 + 236 * 50 + 144_700 * (2 + u64::from(five)) + 2 * 573_700;
    let required = common + TURN * per(n);
    let target = common + TURN * per(n + 8) + 150_000 * (4 + u64::from(five));
    (required, target)
}

fn quoted(hub: &Hub, req: &J, ce: &[u8], required: u64, limit: u64, mult: u128) -> J {
    let v = hub.views().unwrap();
    let before = v.head.state.roots();
    let reply = post(hub, "/v1/draft", req);
    let row = reply.json();
    assert_eq!(reply.status, 200, "{:?}", row.get("error"));
    assert!(same_context(&v, &row));
    let d = &row["data"];
    assert_eq!(d["opType"], MIXED_REQUEST);
    assert_eq!(d["opVersion"], VERSION);
    assert_eq!(d["opName"], "MIXED_REQUEST");
    let bytes = 260 + ce.len();
    let worst = mult * (RATE_BYTE * bytes as u128 + RATE_WORK * u128::from(limit));
    let max_fee = req.get("maxFee").map_or(2 * worst + worst / 4, |v| v.as_str().unwrap().parse::<u128>().unwrap());
    assert_eq!(d["fee"]["sizeBytes"], bytes);
    assert_eq!(d["fee"]["maxWork"], limit.to_string());
    assert_eq!(d["fee"]["worst"], worst.to_string());
    assert_eq!(d["fee"]["maxFee"], max_fee.to_string());
    let tip = req.get("tipPerRu").map_or(0, |v| v.as_str().unwrap().parse::<u128>().unwrap());
    let reserve = max_fee.min(worst + tip * u128::from(limit));
    assert_eq!(d["mixed"]["reserve"], reserve.to_string());
    assert_eq!(d["mixed"]["requiredWork"], required.to_string());
    assert!(required <= limit && limit <= MAX_NETWORK && max_fee >= worst);
    unsigned_projection(d, req, ce, limit, max_fee);
    assert_eq!(hub.views().unwrap().head.state.roots(), before);
    row
}

#[test]
fn mixed05_four_samples_and_switch() {
    let hub = Hub::local();
    let (request, ce) = draft_input(&parts(false, 0, false));
    assert_eq!(refused(&hub, &request), 503);
    hub.set_views(view(0, [9; 32], 1));
    if !EXPECT_MIXED {
        assert_eq!(refused(&hub, &request), 422);
        assert_eq!(post(&hub, "/v1/draft", &request).json()["error"]["code"], "not_admitted");
        return;
    }
    let (five, ce5) = draft_input(&parts(true, 0, false));
    let (stale, s) = draft_input(&parts(false, 5, false));
    let (denied, d) = draft_input(&parts(false, 5, true));
    assert_eq!((ce.len(), ce5.len(), s.len(), d.len()), (381, 478, 381, 384));
    assert_eq!(estimate(0, false), (BASE4, CLIENT4));
    assert_eq!(estimate(0, true), (1_703_800, 2_781_800));
    let ok = quoted(&hub, &request, &ce, BASE4, CLIENT4, 1);
    let big = quoted(&hub, &five, &ce5, 1_703_800, 2_781_800, 1);
    assert_ne!(ok["data"]["txId"], big["data"]["txId"]);
    // A stamped budget cannot establish application success. This same
    // request is a paid STALE_VERSION failure under 163's native oracle.
    let stale_quote = quoted(&hub, &stale, &s, BASE4, CLIENT4, 1);
    assert_ne!(stale_quote["data"]["txId"], ok["data"]["txId"]);
    println!("API05_STALE {stale_quote}");
    assert!(refused(&hub, &denied) < 500);
    println!("API05_FOUR {ok}");
    println!("API05_FIVE {big}");
    limits_and_authority(&hub, &request, &ce);
    hub.set_views(view(0, [9; 32], 1));
    changed_context(&hub, &request, &ce, &ok);
    budgets(&hub, &request, &ce);
    vote_and_wave_edges(&hub);
}

fn changed_context(hub: &Hub, req: &J, ce: &[u8], old: &J) {
    let original = hub.views().unwrap();
    assert!(same_context(&original, old));
    for key in [
        "blockRoot",
        "appRoot",
        "registrationRoot",
        "height",
        "slot",
        "time",
        "ruleVersion",
        "feeAsset",
        "basePerByte",
        "basePerWork",
        "simulationAvailable",
    ] {
        let mut absent = old.clone();
        absent["data"]["mixed"].as_object_mut().unwrap().remove(key);
        assert!(!same_context(&original, &absent), "missing {key}");
    }
    let mut false_promise = old.clone();
    false_promise["data"]["mixed"]["simulationAvailable"] = json!(true);
    assert!(!same_context(&original, &false_promise));
    // A different head can carry the same height and data.
    hub.set_views(view(0, [0x39; 32], 1));
    let moved = hub.views().unwrap();
    let fresh = quoted(hub, req, ce, BASE4, CLIENT4, 1);
    assert_eq!(fresh["data"]["readAt"], old["data"]["readAt"]);
    assert_eq!(fresh["data"]["mixed"]["appRoot"], old["data"]["mixed"]["appRoot"]);
    assert_ne!(fresh["read"]["root"], old["read"]["root"]);
    assert!(!same_context(&moved, old));
    let mut torn = old.clone();
    torn["read"] = fresh["read"].clone();
    assert!(!same_context(&moved, &torn));
    // Price from this state's fee market, even with no external driver.
    hub.set_views(view(0, [0x45; 32], 2));
    let higher = quoted(hub, req, ce, BASE4, CLIENT4, 2);
    assert_ne!(higher["data"]["mixed"]["appRoot"], fresh["data"]["mixed"]["appRoot"]);
    assert_ne!(higher["data"]["txId"], fresh["data"]["txId"]);
    let mut splice = higher.clone();
    splice["data"]["mixed"]["basePerWork"] = fresh["data"]["mixed"]["basePerWork"].clone();
    assert!(!same_context(&hub.views().unwrap(), &splice));
    println!("API05_RATE {higher}");
}

fn budgets(hub: &Hub, request: &J, ce: &[u8]) {
    for n in [1, 8, 64, 86] {
        let v = view(n, [n as u8; 32], 1);
        hub.set_views(v);
        let (floor, limit) = estimate(n, false);
        assert_eq!(floor, BASE4 + 2 * u64::from(n) * TURN);
        assert_eq!(limit, CLIENT4 + 2 * u64::from(n) * TURN);
        let quote = quoted(hub, request, ce, floor, limit, 1);
        if n == 86 {
            // A boundary example, not a new Validator cap. An adapter with
            // a 6M limit must decline rather than silently lower the work.
            assert_eq!(limit, 6_013_100);
            assert!(DESKTOP < limit && limit < MAX_NETWORK);
            let mut smaller = request.clone();
            smaller["maxWork"] = json!(DESKTOP.to_string());
            assert!(refused(hub, &smaller) < 500);
            println!("API05_BOUNDARY {quote}");
        }
    }
    for n in [112, 248] {
        let (floor, _) = estimate(n, false);
        assert!(floor > MAX_NETWORK);
        hub.set_views(view(n, [n as u8; 32], 1));
        assert!(refused(hub, request) < 500);
    }
}

fn limits_and_authority(hub: &Hub, req: &J, ce: &[u8]) {
    let mut explicit = req.clone();
    explicit["maxFee"] = json!("40819200000000000");
    quoted(hub, &explicit, ce, BASE4, CLIENT4, 1);
    explicit["tipPerRu"] = json!("1000000000");
    let clipped = quoted(hub, &explicit, ce, BASE4, CLIENT4, 1);
    println!("API05_CLIPPED {clipped}");
    explicit["maxFee"] = json!("42000000000000000");
    let partial = quoted(hub, &explicit, ce, BASE4, CLIENT4, 1);
    println!("API05_PARTIAL {partial}");
    explicit["maxFee"] = json!("50000000000000000");
    let tipped = quoted(hub, &explicit, ce, BASE4, CLIENT4, 1);
    println!("API05_TIPPED {tipped}");
    explicit["maxFee"] = json!("40819199999999999");
    assert!(refused(hub, &explicit) < 500);
    for limit in [CLIENT4, DESKTOP, MAX_NETWORK] {
        let mut candidate = req.clone();
        candidate["maxWork"] = json!(limit.to_string());
        quoted(hub, &candidate, ce, BASE4, limit, 1);
    }
    for (field, value) in [
        ("maxWork", json!((CLIENT4 - 1).to_string())),
        ("maxWork", json!((MAX_NETWORK + 1).to_string())),
        ("nonce", json!("1")),
        ("nonceLane", json!(16)),
        ("principal", json!(h32(&ZERO32))),
        ("signer", json!(h(&[0xee; 20]))),
        ("keyType", json!(2)),
        ("feeMode", json!(1)),
        ("opVersion", json!(2)),
    ] {
        let mut bad = req.clone();
        bad[field] = value;
        assert!(refused(hub, &bad) < 500, "{field}");
    }
    let mut nested = req.clone();
    nested["body"]["entries"][1]["opType"] = json!(MIXED_REQUEST);
    assert!(refused(hub, &nested) < 500);
    let mut trailing = req.clone();
    let item = &mut trailing["body"]["entries"][0]["body"];
    *item = json!(format!("{}00", item.as_str().unwrap()));
    assert!(refused(hub, &trailing) < 500);
    let no_owner = view(0, [0x31; 32], 1);
    // A distinct existing person with no wallet link cannot be the principal.
    let mut borrowed = req.clone();
    borrowed["principal"] = json!(h32(&[0xb1; 32]));
    hub.set_views(no_owner);
    assert!(refused(hub, &borrowed) < 500);
    let mut unfunded = view(0, [0x32; 32], 1);
    let asset = unfunded.schedule.rules_at(10).unwrap().currency_asset;
    chain_exec::money::debit(&mut unfunded.head.state, HolderKind::Principal, &OWNER, &asset, 10u128.pow(27)).unwrap();
    hub.set_views(unfunded);
    assert!(refused(hub, req) < 500);
}

fn vote_and_wave_edges(hub: &Hub) {
    use chain_exec::typed::{Poll, Wave};
    use chain_tx::wave_ops::wave;
    let mut current = view(0, [0x77; 32], 1);
    let s = &mut current.head.state;
    let mut waves = Vec::new();
    for id in 0x51..=0x5c {
        typed::put(
            s,
            &keys::wave(&[id; 32]),
            &Wave { version: 1, controller: [0xb1; 32], wave_type: 1, status: wave::OPEN, ..Wave::default() },
        )
        .unwrap();
        let mut rep = vec![1, 2];
        rep.extend([id; 32]);
        rep.extend([0; 36]);
        rep.extend(1i64.to_be_bytes());
        rep.extend(0u64.to_be_bytes());
        waves.push((0x0701, rep));
    }
    let day = 20_832;
    let mut lists = HeldLists::new();
    let rows = vec![TdhLeaf { wallet: DIRECT, cid: [0xc1; 32], identity_tdh: 200, wallet_tdh: 200, wallet_count: 1 }];
    let (wallet_root, changes_root) = lists.insert(day, rows, vec![]).unwrap();
    typed::put(s, &keys::tdh_day(day), &TdhDay { wallet_root, wallet_count: 1, changes_root, ..Default::default() })
        .unwrap();
    let mut polls = Vec::new();
    for id in 0x61..=0x69 {
        typed::put(
            s,
            &keys::poll(&[id; 32]),
            &Poll {
                wave_id: [0x51; 32],
                options_hash: [9; 32],
                option_count: 32,
                max_choices: 2,
                close_time: MOMENT + 60_000,
                snapshot_day: day,
                wallet_root,
                min_tdh: 150,
                only_posters: false,
                status: chain_exec::decisions::polls::poll_status::OPEN,
                ballots: 0,
                tallies: vec![0; 32],
                origin: NATIVE,
            },
        )
        .unwrap();
        let mut ballot = vec![id; 32];
        ballot.extend(1u32.to_be_bytes());
        ballot.extend(0u32.to_be_bytes());
        ballot.extend(DIRECT);
        polls.push((0x0608, ballot));
    }
    hub.set_views(current);
    hub.add_tdh(TdhHeld::of(&lists, day).unwrap());
    for (label, rows, floor, limit, size) in
        [("WAVE12", waves, 4_223_800, 6_023_800, 1392), ("POLL9", polls, 4_666_600, 6_016_600, 876)]
    {
        let (mut obj, ce) = draft_input(&rows);
        assert_eq!(ce.len() + 260, size);
        assert_eq!(floor + (rows.len() as u64) * 150_000, limit);
        assert!(DESKTOP < limit && limit < MAX_NETWORK);
        let result = quoted(hub, &obj, &ce, floor, limit, 1);
        println!("API05_{label} {result}");
        obj["maxWork"] = json!(DESKTOP.to_string());
        assert!(refused(hub, &obj) < 500);
    }
}

include!("race05.rs");

include!("same_head05.rs");
include!("approve05.rs");

include!("wallet_forms05.rs");

// A local draft must survive the same unsigned/split representation
// used by the wallet. Nothing here signs or sends a transaction.
#[test]
fn the_wallet_can_return_a_provider_bond_draft_at_its_own_rule() {
    for version in [19, 20, 21] {
        let rules = crate::tests_tx_ops::joint_fixture(version);
        let mut views = view(0, [9; 32], 1);
        views.schedule = Arc::new((*views.schedule).clone().map_rule_sets(|_| rules.clone()));
        let hub = Hub::local();
        hub.set_views(views);
        let input = json!({"opType":"PROVIDER_BOND_ADD","signer":h(&DIRECT),"body":{"amount":"1"}});
        let reply = post(&hub, "/v1/draft", &input);
        assert_eq!(reply.status, 200, "{}", reply.json()["error"]);
        let d = &reply.json()["data"];
        assert_eq!(d["typedData"]["primaryType"], "ProviderBondAdd");
        let split = json!({"unsigned":d["unsigned"],"signatures":[]});
        let split = split.as_object().unwrap();
        let bytes = draft::signed_bytes_at(split, Some(&rules)).unwrap();
        let tx = SignedTx::decode_admitted(&bytes, &rules).unwrap();
        assert_eq!(tx.header.rule_version, version);
        assert_eq!(tx.network_id, rules.network_id);
        assert!(tx.signatures.is_empty());
        assert_eq!(h(&tx.unsigned_bytes().unwrap()), d["unsigned"]);
        assert_eq!(h32(&tx.tx_id().unwrap()), d["txId"]);
        assert!(draft::precheck(&hub.views().unwrap(), &bytes).is_err());
        assert!(draft::signed_bytes(split).is_err());

        // A nonempty list changes only the signature section. A dummy
        // entry must still fail verification in the normal submit path.
        let entry = chain_tx::header::SigEntry {
            role: chain_tx::header::ROLE_SIGNER,
            key_type: 1,
            sig: vec![0; 65],
            proof: vec![],
        };
        let packet = json!({"unsigned":d["unsigned"],"signatures":[{"sig":h(&entry.sig)}]});
        let assembled = draft::signed_bytes_at(packet.as_object().unwrap(), Some(&rules)).unwrap();
        let expected = SignedTx { signatures: vec![entry], ..tx };
        assert_eq!(assembled, expected.encode().unwrap());
        assert_eq!(h32(&expected.tx_id().unwrap()), d["txId"]);
        assert!(draft::precheck(&hub.views().unwrap(), &assembled).is_err());

        let prior = crate::tests_tx_ops::joint_fixture(if version == 20 { 19 } else { 20 });
        assert!(draft::signed_bytes_at(split, Some(&prior)).is_err());
        let mut other = rules.clone();
        other.network_id = [17; 32];
        assert!(draft::signed_bytes_at(split, Some(&other)).is_err());
    }
}

// These requests use the same funded, current-head fixture as the mixed drafts.
// The browser gets typed fields from the exact bytes submitted for approval.
#[test]
fn champion_wallet_requests_round_trip() {
    use chain_tx::champion_keys::{JOINT_QUORUM, JOINT_SEATS};
    assert_eq!((JOINT_SEATS, JOINT_QUORUM), (32, 22));
    let hub = Hub::local();
    hub.set_views(view(0, [9; 32], 1));
    let catalog = super::draft::ops_json(&hub.views().unwrap()).unwrap();
    let rows = catalog["ops"].as_array().unwrap();
    for (code, version) in [(0x1103, 3), (0x1103, 4), (0x110d, 2), (0x1112, 3), (0x1113, 1), (0x1113, 2), (0x1114, 1)] {
        assert!(rows.iter().any(|r| r["opType"] == code && r["opVersion"] == version), "{code:x}/{version}");
    }
    assert!(!rows.iter().any(|r| r["opType"] == 0x1109));
    let id = h32(&[7; 32]);
    let blank = h32(&ZERO32);
    let request = |op: &str, version: u16, body: J| {
        json!({
            "opType":op, "opVersion":version, "principal":h32(&OWNER), "signer":h(&DIRECT), "body":body,
        })
    };
    let relay = |term: u32, len: usize| {
        let mut approval = vec![0x25; len];
        approval[0] = 3;
        request(
            "KEY_COMMITTEE_RESHARE",
            3,
            json!({
                "championId":id, "term":term, "revision":1, "rosterDay":2, "keyId":id,
                "commitmentsRoot":id,"source":id,"approval":h(&approval),
            }),
        )
    };
    for (input, primary) in [
        (request("CHAMPION_VOTE", 1, json!({"actDigest":id,"choice":8})), "ChampionVote"),
        (request("CHAMPION_VOTE", 2, json!({"actDigest":id,"cut":id,"index":"7","prior":id})), "ChampionVote2"),
        (
            request(
                "CHAMPION_FINDING",
                1,
                json!({
                    "championId":id, "action":1,"source":0,"actDigest":blank,"requestId":blank,
                    "sampleBps":0,"quantity":0,"maxCost":"0","expiresAt":"0","evidence":"0x0001",
                }),
            ),
            "ChampionFinding",
        ),
        (relay(0, 1011), "KeyCommitteeReshare3"),
        (relay(1, 1111), "KeyCommitteeReshare3"),
    ] {
        let drafted = post(&hub, "/v1/draft", &input);
        let row = drafted.json();
        let v = hub.views().unwrap();
        let structural;
        let d = if primary == "KeyCommitteeReshare3" {
            // A fabricated committee cannot pass through a real request.
            // Only inspect the schema and price on this isolated fixture.
            assert_eq!(drafted.status, 503, "{}", row["error"]);
            structural = super::draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
            &structural
        } else {
            assert_eq!(drafted.status, 200, "{primary} {}", row["error"]);
            &row["data"]
        };
        assert_eq!(d["opName"], input["opType"]);
        assert_eq!(d["typedData"]["primaryType"], primary);
        if primary == "KeyCommitteeReshare3" {
            assert_eq!(d["typedData"]["message"]["body"]["approval"], input["body"]["approval"]);
        }
        let data = json!({"unsigned":d["unsigned"],"signatures":[]});
        let reply = post(&hub, "/v1/describe", &data);
        let read = reply.json();
        let desc;
        let review = if primary == "KeyCommitteeReshare3" {
            assert_eq!(reply.status, 503, "{}", read["error"]);
            desc = super::super::policy::describe(&v, data.as_object().unwrap(), None).unwrap();
            &desc
        } else {
            assert_eq!(reply.status, 200, "{primary} {}", read["error"]);
            &read["data"]
        };
        assert_eq!(review["typedData"], d["typedData"]);
        assert_eq!(review["txId"], d["txId"]);
        assert_eq!(review["opVersion"], input["opVersion"]);
        let blank_tx = super::draft::signed_bytes_at(data.as_object().unwrap(), Some(&rules19())).unwrap();
        let tx = SignedTx::decode_admitted(&blank_tx, &rules19()).unwrap();
        assert_eq!(tx.unsigned_bytes().unwrap(), chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap());
        let op = crate::tx_ops::op_of(&tx, &tx.tx_id().unwrap()).unwrap();
        assert_eq!(op.kind, input["opType"].as_str().unwrap().to_ascii_lowercase());
    }
    for bad in [
        relay(0, 1012),
        relay(1, 1112),
        request("CHAMPION_VOTE", 1, json!({"actDigest":id,"choice":9})),
        request("CHAMPION_VOTE", 2, json!({"actDigest":id,"choice":1})),
        request("CHAMPION_VOTE", 3, json!({"actDigest":id,"choice":1})),
        request("0x1109", 1, json!({})),
    ] {
        assert!(super::draft::build_draft(&hub.views().unwrap(), bad.as_object().unwrap(), None).is_err());
        assert_ne!(post(&hub, "/v1/draft", &bad).status, 200);
    }
}

pub(super) fn champion_opening(v: &Views, rules: &Rules) -> (SignedTx, u128, u128) {
    use chain_tx::champion_lifecycle::voted;
    use chain_tx::schema::Value::{self, Bool, Bytes, List, Struct, Uint as U};
    let (plan, prepaid, liquidity) =
        chain_exec::voted_funding_quote(rules, OWNER, 4097, 12, 14, RATE_BYTE, RATE_WORK).unwrap();
    let id = |n| Bytes(vec![n; 32]);
    let time = |slot| U(u128::from(v.schedule.slot_start_ms(slot).unwrap()));
    let header = TxHeader {
        rule_version: 19,
        principal: OWNER,
        key_type: 1,
        key_id: address_word(&DIRECT),
        fee_mode: 3,
        max_fee: 200_000_000_000_000_000,
        max_work: MAX_NETWORK,
        expires_at: v.schedule.slot_start_ms(11).unwrap(),
        not_before: MOMENT,
        ..TxHeader::default()
    };
    let mut fields = vec![
        U(1),
        id(1),
        id(2),
        id(3),
        Value::b32(&plan),
        id(0),
        id(0),
        id(0),
        id(7),
        id(8),
        U(41),
        time(8),
        time(17),
        time(10),
        time(12),
        time(15),
        time(9),
        time(14),
        U(3),
        U(500),
        U(1),
        U(2),
        id(9),
        id(10),
        U(17),
        U(3),
        List(vec![Struct(vec![
            id(1),
            U(3),
            U(4),
            U(0),
            U(1),
            id(2),
            U(7),
            id(3),
            id(4),
            id(0),
            time(15),
            U(0),
            U(0),
            U(0),
            Bytes(vec![11; 64]),
            Bytes(vec![0; 64]),
        ])]),
        Struct(vec![
            Value::b32(&rules.currency_asset),
            U(header.max_fee),
            U(MAX_NETWORK.into()),
            time(11),
            U(0),
            U(4096),
        ]),
        Bytes([vec![255; 4], vec![0; 12]].concat()),
        Bytes(vec![2; 96]),
        id(12),
        U(6),
        Bool(false),
        Bool(true),
        U(4097),
    ];
    let open = |fields: &[Value]| voted::Body::parse(&Struct(fields.to_vec())).unwrap();
    fields[2] = Value::b32(&open(&fields).opening_action(&NETWORK_ID_CHAIN_1).unwrap());
    fields[1] = Value::b32(&open(&fields).expect_source(&NETWORK_ID_CHAIN_1, &header));
    let tx = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header,
        op_type: 0x1103,
        op_version: 4,
        body: Struct(fields),
        signatures: vec![],
    };
    (tx, prepaid, liquidity)
}

#[test]
fn champion_wallet_opening_quotes_count_separately_and_checks_the_signed_plan() {
    use chain_tx::schema::Value::{Bytes, Struct};
    let v = view(0, [9; 32], 1);
    let rules = rules19();
    let fr = chain_node::read::fee_rules_of(&rules).unwrap();
    let base = chain_exec::fees::base_fees_of(&v.head.state, &fr).unwrap();
    let (tx, prepaid, liquidity) = champion_opening(&v, &rules);
    let mut fields = tx.body.as_struct().unwrap().to_vec();
    let typed = crate::send::typed_data(&tx).unwrap();
    let body = &typed["message"]["body"];
    assert_eq!(typed["primaryType"], "ChampionAct4");
    assert_eq!(typed["types"]["ChampionActVerdict"].as_array().unwrap().len(), 16);
    let request = json!({
        "opType":"CHAMPION_ACT","opVersion":4,"principal":h32(&OWNER),"signer":h(&DIRECT),
        "body":body,"maxFee":tx.header.max_fee.to_string(),"maxWork":MAX_NETWORK,
        "notBefore":MOMENT.to_string(),"expiresAt":tx.header.expires_at.to_string(),
    });
    let built = super::draft::build_draft(&v, request.as_object().unwrap(), Some(&base)).unwrap();
    assert_eq!(built["championFunding"]["prepaid"], prepaid.to_string());
    assert_eq!(built["championFunding"]["liquidity"], liquidity.to_string());
    assert_eq!(built["typedData"]["message"]["body"], *body);
    let unsigned = json!({"unsigned":built["unsigned"],"signatures":[]});
    let reviewed = super::super::policy::describe(&v, unsigned.as_object().unwrap(), Some(&base)).unwrap();
    assert_eq!(reviewed["championFunding"], built["championFunding"]);
    let hub = Hub::local();
    hub.set_views(view(0, [9; 32], 1));
    assert!(hub.wallet_review(&v, None, built.clone()).is_err());
    assert!(hub.wallet_review(&v, unsigned.get("unsigned"), reviewed).is_err());
    assert!(super::draft::champion_funding(&v, &rules, &tx, 4097, Some(&base)).is_err());
    assert!(super::draft::champion_funding(&v, &rules, &tx, 2048, None).is_err());
    fields[4] = Bytes(vec![44; 32]);
    assert!(super::draft::champion_funding(
        &v,
        &rules,
        &SignedTx { body: Struct(fields.clone()), ..tx.clone() },
        2048,
        Some(&base)
    )
    .is_err());
    fields[28] = Bytes(vec![255; 16]);
    assert!(crate::send::typed_data(&SignedTx { body: Struct(fields), ..tx }).is_none());
}

#[test]
fn champion_wallet_mandate_uses_the_shared_money_rule() {
    use chain_exec::typed::AccountPolicy;
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
    let mut v = view(0, [9; 32], 1);
    let account = [0x91; 32];
    let p = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut v.head.state, &keys::principal(&account), &p).unwrap();
    let members = [DIRECT, [0xb3; 20]].map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(&a) });
    let first = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let second = PolicyNode::new(node::MEMBER, vec![], vec![1]);
    let both = vec![first.clone(), second, PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let policy = Policy::from_rules(members.to_vec(), vec![(class::MONEY, both), (class::POLICY, vec![first])]);
    chain_exec::policy::put(&mut v.head.state, &account, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    let hub = Hub::local();
    hub.set_views(v);
    let mut wire = vec![1, 2];
    wire.extend(NETWORK_ID_CHAIN_1);
    wire.extend(account);
    wire.extend([0x22; 32]);
    wire.extend(0u64.to_be_bytes());
    wire.extend([9; 32]);
    wire.extend(2u32.to_be_bytes());
    wire.extend([5; 32]);
    let request = json!({"opType":"MANDATE_SET","opVersion":2,"principal":h32(&account),
        "signer":h(&DIRECT),"body":{"action":h(&wire)}});
    let reply = post(&hub, "/v1/draft", &request);
    let row = reply.json();
    assert_eq!(reply.status, 200, "{}", row["error"]);
    let d = &row["data"];
    assert_eq!(d["typedData"]["primaryType"], "MandateSet2");
    let unsigned = json!({"unsigned":d["unsigned"],"signatures":[]});
    let reply = post(&hub, "/v1/describe", &unsigned);
    let row = reply.json();
    assert_eq!(reply.status, 200, "{}", row["error"]);
    assert_eq!(row["data"]["typedData"], d["typedData"]);
    assert_eq!(row["data"]["principal"]["kind"], "shared");
    let tx = super::draft::signed_bytes_at(unsigned.as_object().unwrap(), Some(&rules19())).unwrap();
    let mut tx = SignedTx::decode_admitted(&tx, &rules19()).unwrap();
    tx.signatures.push(chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] });
    let admitted = chain_tx::envelope::admit(&tx.encode().unwrap(), &rules19()).unwrap();
    assert_eq!(admitted.policy_class_in(true), Some(class::MONEY));
}
