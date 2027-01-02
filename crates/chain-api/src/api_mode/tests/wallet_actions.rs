//! Build and review unsigned requests against the first chain's registered
//! definitions. The clock and balances here are local examples.
use super::*;
use crate::{api_mode::reads::ApiError, send, tests_tx_ops::joint_fixture};
use chain_exec::{jobs, money, typed::DeliveryJob};
use chain_tx::{actions, beyond, codes, envelope::SignedTx, ids::NETWORK_ID_CHAIN_1};
use keys::HolderKind;

mod rotation;

const KEY: [u8; 20] = [62; 20];
const OWNER: B32 = [17; 32];
const BALANCE: u128 = 500_000_000_000_000_000_000;

fn view(r: &Rules, funded: bool) -> Views {
    let net = NETWORK_ID_CHAIN_1;
    let clock = Schedule::new(vec![Entry::new(1, Rules::v1(net).params(), 0, T0)], net).map_rule_sets(|_| r.clone());
    let mut s = State::new();
    identity(&mut s, &OWNER, &[KEY], "");
    typed::put(
        &mut s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
    )
    .unwrap();
    if funded {
        for (kind, holder) in [(HolderKind::Address, address_word(&KEY)), (HolderKind::Principal, OWNER)] {
            money::credit(&mut s, kind, &holder, &r.currency_asset, BALANCE).unwrap();
        }
    }
    let mut v = views_with(&s, None, clock);
    v.network_id = net;
    v
}

fn catalogue(v: &Views) -> Vec<(u16, u16)> {
    let n = |x: &J| u16::try_from(x.as_u64().unwrap()).unwrap();
    let answer = draft::ops_json(v).unwrap();
    answer["ops"].as_array().unwrap().iter().map(|o| (n(&o["opType"]), n(&o["opVersion"]))).collect()
}

#[test]
fn only_the_complete_action_table_exposes_the_additional_forms() {
    let old = joint_fixture(19);
    let current = joint_fixture(20);
    assert!(!actions::active(&old));
    assert!(actions::active(&current));
    assert_eq!(old.currency_asset, current.currency_asset);
    assert_eq!(catalogue(&view(&old, false)), old.ops);
    let mut v = view(&current, false);
    let forms = catalogue(&v);
    assert_eq!(forms, current.ops);
    assert_eq!(forms, actions::definition().ops);
    let next = joint_fixture(21);
    assert!(actions::active(&next));
    assert_eq!(next.currency_asset, current.currency_asset);
    assert_eq!(catalogue(&view(&next, false)), forms);
    let switch = joint_fixture(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
    assert!(!actions::active(&switch));
    let switched = catalogue(&view(&switch, false));
    assert!(forms.iter().all(|(code, _)| !matches!(*code, actions::REGISTER_END | 0x10f0..=0x10f2)));
    v.network_id = NID;
    let foreign = catalogue(&v);
    let mut changed = current.clone();
    changed.ops.swap(0, 1);
    assert!(!actions::active(&changed));
    let unregistered = catalogue(&view(&changed, false));
    let additions = actions::DIRECT.iter().chain(beyond::DIRECT).map(|code| (*code, 1));
    for (code, version) in additions.chain(beyond::VERSIONS.iter().chain(actions::HIGH_FILLS).copied()) {
        assert!(forms.contains(&(code, version)));
        if matches!(code, 0x1435 | 0x1436) {
            for rules in [&current, &next] {
                assert!(rules.runs(code, version));
                assert!(!rules.accepts_op(code, version));
                let refusal = draft::check_op(rules, code, version).unwrap_err();
                assert_eq!(refusal.code, "not_admitted");
                assert!(refusal.message.contains("seed"));
            }
        } else {
            assert!(draft::check_op(&current, code, version).is_ok());
            assert!(draft::check_op(&next, code, version).is_ok());
        }
        assert!(draft::check_op(&old, code, version).is_err());
        assert!(!switch.accepts_op(code, version));
        let refusal = draft::check_op(&switch, code, version).unwrap_err();
        assert_eq!(refusal.code, "not_admitted");
        assert!(!refusal.message.contains("deliveryOpen"));
        assert!(!switched.contains(&(code, version)));
        assert!(!foreign.contains(&(code, version)));
        assert!(!unregistered.contains(&(code, version)));
    }
}

fn build(v: &Views, input: &J) -> Result<J, ApiError> {
    draft::build_draft(v, input.as_object().unwrap(), None)
}

fn review(v: &Views, made: &J) -> SignedTx {
    let rules = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let blank = json!({"unsigned": made["unsigned"], "signatures":[]});
    let input = blank.as_object().unwrap();
    let summary = crate::api_mode::policy::describe(v, input, None).unwrap();
    for key in ["opName", "opType", "opVersion", "typedData", "txId"] {
        assert!(!made[key].is_null());
        assert_eq!(summary[key], made[key], "{key}");
    }
    assert_eq!(summary["complete"], false);
    assert_eq!(summary["ready"], false);
    assert_eq!(summary["submit"], json!([]));
    let wire = draft::signed_bytes_at(input, Some(rules)).unwrap();
    assert!(draft::precheck(v, &wire).is_err());
    let tx = SignedTx::decode_admitted(&wire, rules).unwrap();
    assert!(tx.encode().unwrap() == wire);
    assert_eq!(made["txId"], h32(&tx.tx_id().unwrap()));
    assert_eq!(made["typedData"]["domain"]["salt"], h32(&NETWORK_ID_CHAIN_1));
    assert_eq!(made["envelope"]["header"]["maxWork"], made["fee"]["maxWork"]);
    assert_eq!(made["envelope"]["header"]["maxFee"], made["fee"]["maxFee"]);
    tx
}

#[test]
fn new_wallet_bodies_need_their_exact_network_version_and_fields() {
    let r = joint_fixture(20);
    let v = view(&r, true);
    let old = joint_fixture(19);
    let prior = view(&old, true);
    let mut incomplete = r.clone();
    incomplete.ops.retain(|pair| *pair != (0x142b, 1));
    let id = h32(&[7; 32]);
    let cid = h(&[&[1, 85, 18, 32][..], &[9; 32]].concat());
    let fee = json!({"recipient":h32(&ZERO32),"bps":0,"flat":"0"});
    let settle = json!({"workId":id,"accountIndex":1,"to":2});
    let run = json!({"workId":id,"accountIndex":1,"run":1,"maxSteps":1});
    let claim = json!({"workId":id,"accountIndex":1,"classIndex":1,"mode":1,"quantity":"1",
        "serials":[],"of":h32(&ZERO32),"minOut":"0"});
    let create = json!({"decisionId":id,"expectedConfigVersion":1,"manifestHash":id,
        "contentCid":cid,"actHash":h32(&[8;32])});
    let order = json!({"orderRef":id,"quantity":"2","serial":"0","limit":"300",
        "takerFee":fee,"signed":"0x","coSigs":[],"minHigh":"175"});
    let basket = json!({"basketId":id,"lotSerials":[],"extraSerials":[],"minBasis":[],
        "limit":"300","takerFee":fee,"minHigh":"175"});
    for (code, version, name, actor, body, field) in [
        (0x1889, 1, "NftEscrowSettle", OWNER, settle, "to"),
        (0x188a, 1, "NftEscrowClaim", OWNER, claim, "mode"),
        (0x188c, 1, "NftPayorderRun", OWNER, run, "maxSteps"),
        (0x0604, 2, "SubmissionCreate2", OWNER, create, "actHash"),
        (0x140e, 2, "OrderFill2", ZERO32, order, "minHigh"),
        (0x142c, 2, "BasketFill2", ZERO32, basket, "minHigh"),
    ] {
        let mut input = json!({"opType":code,"opVersion":version,"principal":h32(&actor),
            "signer":h(&KEY),"body":body});
        assert!(build(&prior, &input).is_err());
        let made = build(&v, &input).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let mut tx = review(&v, &made);
        assert_eq!(tx.header.principal, actor);
        assert_eq!(tx.header.key_id, address_word(&KEY));
        assert_eq!(made["typedData"]["primaryType"], name);
        assert_eq!(made["typedData"]["message"]["body"][field], body[field]);
        assert!(send::typed_data(&tx).is_none());
        assert!(send::draft_data(&tx, &old).is_none());
        assert!(send::draft_data(&tx, &incomplete).is_none());
        tx.network_id = NID;
        assert!(send::draft_data(&tx, &r).is_none());
        input["body"].as_object_mut().unwrap().remove(field).unwrap();
        assert!(build(&v, &input).is_err(), "{name} missing {field}");
    }
}

fn mirror_requests() -> [(u16, J); 4] {
    let work = h32(&[7; 32]);
    let address = h32(&address_word(&KEY));
    [
        (0x1460, json!({"bridge":1,"workId":work,"classIndex":1,"serial":"1","quantity":"1","recipient":address})),
        (
            0x1461,
            json!({"bridge":1,"workId":work,"classIndex":1,"serial":"1","recipientKind":1,"recipient":h32(&OWNER),
         "sender":address,"quantity":"1","fee":"0","minBasis":"0","countOf":h32(&ZERO32)}),
        ),
        (0x1467, json!({"index":1})),
        (0x1468, json!({"bridge":1,"n":"1"})),
    ]
}

fn named_mirror(rules: &Rules, code: u16, body: &J) {
    let v = view(rules, true);
    let table = draft::ops_json(&v).unwrap();
    let row = table["ops"].as_array().unwrap().iter().find(|o| o["opType"] == code).unwrap();
    assert_eq!(row["opVersion"], 1);
    assert_eq!(row["principalZero"], false);
    let mut request = json!({"opType":code,"signer":h(&KEY),"body":body});
    let missing = build(&v, &request).unwrap_err();
    request["principal"] = json!(h32(&ZERO32));
    let empty = build(&v, &request).unwrap_err();
    request["principal"] = json!(h32(&OWNER));
    let mut tx = review(&v, &build(&v, &request).unwrap());
    assert_eq!(tx.header.principal, OWNER);
    chain_tx::envelope::check_header(&tx, rules).unwrap();
    tx.header.principal = ZERO32;
    let expected = chain_tx::Reject::header(codes::PRE_IDENTITY_OP, 2);
    assert_eq!(chain_tx::envelope::check_header(&tx, rules), Err(expected));
    let blank = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()),"signatures":[]});
    let external = crate::api_mode::policy::describe(&v, blank.as_object().unwrap(), None).unwrap_err();
    for refusal in [missing, empty, external] {
        assert_eq!((refusal.status, refusal.code), (422, "inadmissible"));
        assert!(refusal.message.starts_with(&format!(
            "0x{:04X} {}, detail {}",
            expected.code,
            codes::name(expected.code),
            expected.detail
        )));
    }
}

#[test]
fn registered_mirror_requests_name_an_identity_before_signing() {
    let current = joint_fixture(20);
    let old = joint_fixture(19);
    let mut incomplete = current.clone();
    incomplete.ops.swap(0, 1);
    for (code, body) in mirror_requests() {
        assert!(current.principal_zero_ops.contains(&code));
        named_mirror(&current, code, &body);
        for earlier in [&old, &incomplete] {
            draft::check_mirror_principal(earlier, code, &ZERO32).unwrap();
            assert!(!catalogue(&view(earlier, false)).contains(&(code, 1)));
        }
    }
    draft::check_mirror_principal(&current, 0x142c, &ZERO32).unwrap();
}

#[test]
fn only_an_existing_pair_can_offer_the_two_exits_on_the_dormant_switch() {
    use chain_tx::{
        eth_lines::{EthLineParam, EthLineRole},
        params::NftBridgeParam,
        rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
    };
    let empty = joint_fixture(FIRST_CHAIN_SWITCH_RULE_VERSION);
    assert!(!actions::active(&empty));
    let mut retained = empty.clone();
    for n in [2u8, 3] {
        retained.eth_line_params[usize::from(n - 1)] = EthLineParam {
            account: [n; 20],
            code_hash: [n + 100; 32],
            role: EthLineRole::NFT_MIRROR,
            rank: 3,
            share: 1,
            last_block: 0,
        };
    }
    retained.nft_bridges[0] = Some(NftBridgeParam { mirror721_line: 2, mirror1155_line: 3, closing: 0 });
    let mut duplicate = retained.clone();
    duplicate.nft_bridges[0].as_mut().unwrap().mirror721_line = 3;
    let mut earlier_money = retained.clone();
    earlier_money.currency_asset = joint_fixture(20).currency_asset;
    let mut missing = retained.clone();
    missing.ops.retain(|(code, _)| !matches!(code, 0x1461 | 0x1468));
    let mut closing = retained.clone();
    closing.nft_bridges[0].as_mut().unwrap().closing = 1;
    for listed in [&retained, &closing] {
        assert!(!actions::active(listed));
        let v = view(listed, true);
        let mut other = view(listed, true);
        other.network_id = NID;
        let available: Vec<_> = catalogue(&v).into_iter().filter(|(c, v)| send::needs_action_rules(*c, *v)).collect();
        assert_eq!(available, [(0x1461, 1), (0x1468, 1)]);
        for (code, body) in mirror_requests() {
            let request = json!({"opType":code,"signer":h(&KEY),"principal":h32(&OWNER),"body":body});
            let exit = matches!(code, 0x1461 | 0x1468);
            assert_eq!(send::prior_mirror(code, 1, listed), exit);
            assert!(!send::prior_mirror(code, 2, listed));
            assert!(build(&other, &request).is_err());
            assert!(!catalogue(&other).contains(&(code, 1)));
            if exit {
                named_mirror(listed, code, &body);
                let tx = review(&v, &build(&v, &request).unwrap());
                assert!(send::registry_for(&tx, listed).is_some());
                for invalid in [&empty, &duplicate, &earlier_money, &missing] {
                    assert!(!send::prior_mirror(code, 1, invalid));
                    assert!(send::registry_for(&tx, invalid).is_none());
                    assert!(send::draft_data(&tx, invalid).is_none());
                    assert!(build(&view(invalid, true), &request).is_err());
                }
            } else {
                assert_eq!(build(&v, &request).unwrap_err().code, "not_admitted");
            }
        }
    }
}

// A wallet starts from a body and a signer. In particular, it has no fee
// cap or work limit copied from an earlier transaction.
pub(super) fn market_default(
    v: &Views,
    code: u16,
    version: u16,
    signer: &[u8; 20],
    body: &J,
    minimum: u64,
) -> (SignedTx, chain_econ::fees::Fee) {
    use chain_econ::fees::{Payer, TxTerms};
    use chain_tx::{envelope, header, ops::Op, work};
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    assert!(work::market::catalogue::active(r));
    let mut input = json!({"opType":code, "opVersion":version, "signer":h(signer), "body":body});
    let rates = chain_node::read::fee_rules_of(r).unwrap();
    let base = chain_exec::fees::base_fees_of(&v.head.state, &rates).unwrap();
    let quote = |p: &J| draft::build_draft(v, p.as_object().unwrap(), Some(&base));
    let made = quote(&input).unwrap();
    let tx = review(v, &made);
    assert_eq!((tx.op_type, tx.op_version), (code, version));
    let hd = &tx.header;
    assert_eq!((hd.key_type, hd.fee_mode, hd.tip_per_ru, hd.nonce_lane), (1, 3, 0, 0));
    assert_eq!((hd.key_id, hd.principal), (address_word(signer), ZERO32));
    chain_exec::nonce::check_in(&v.head.state, &ZERO32, &hd.key_id, 0, hd.nonce).unwrap();
    envelope::check_window(hd, v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap()).unwrap();
    let op = if version == 2 {
        envelope::wallet_form_draft(r, code, version, &tx.body)
    } else {
        Op::from_value(code, &tx.body)
    }
    .unwrap();
    op.check(hd, r).unwrap();
    // Only the size of a wallet signature enters the price. Leave the
    // request unsigned and keep it out of the submission path.
    let mut sized = tx.clone();
    sized.signatures.push(header::SigEntry { role: header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] });
    let stored = chain_exec::tx::stored_for_admission(&v.head.state, &op, &ZERO32).unwrap();
    let bound = work::admission_bound_for_header(&op, &sized.signatures, r, false, &stored, hd).unwrap();
    assert_eq!(bound, minimum, "{code:04X}.{version}");
    assert_eq!(hd.max_work, minimum + 150_000);
    assert!(hd.max_work <= r.max_tx_work);
    let size = sized.encode().unwrap().len() as u64;
    assert_eq!(made["fee"]["sizeBytes"], size);
    let terms = TxTerms::new(size, hd.max_work, hd.max_fee, hd.tip_per_ru);
    let balance = money::balance(&v.head.state, HolderKind::Address, &hd.key_id, &r.currency_asset).unwrap();
    let fee = rates.fee(&base, terms, Payer::AddressAccount, balance, None).unwrap();
    fee.cover(None).unwrap();
    assert_eq!(made["fee"]["worst"], fee.worst().to_string());
    assert_eq!(hd.max_fee, node_api::chain::transfer_most(node_api::chain::Amount(fee.worst())).0);
    for low in [minimum, hd.max_work - 1] {
        input["maxWork"] = json!(low.to_string());
        let e = quote(&input).unwrap_err();
        assert_eq!((e.status, e.code), (400, "bad_request"));
        assert!(e
            .message
            .starts_with(&format!("maxWork {low} is too low: this transaction needs at least {}.", hd.max_work)));
    }
    input["maxWork"] = json!(hd.max_work.to_string());
    input["maxFee"] = json!(hd.max_fee.to_string());
    assert_eq!(quote(&input).unwrap(), made);
    (tx, fee)
}

#[test]
fn market_drafts_price_a_single_item_and_a_full_list_at_the_registered_rates() {
    let r = joint_fixture(20);
    let v = view(&r, true);
    let id = h32(&[7; 32]);
    let bidder = h32(&address_word(&KEY));
    let fee = json!({"recipient":h32(&ZERO32),"bps":0,"flat":"0"});
    let check = |code, version, body: J, minimum| {
        market_default(&v, code, version, &KEY, &body, minimum);
    };
    check(
        0x140e,
        2,
        json!({"orderRef":id,"quantity":"1","serial":"0","limit":"200",
        "takerFee":fee,"signed":"0x","coSigs":[],"minHigh":"100"}),
        1_751_600,
    );
    for (kind, minimum) in [(1, 354_700), (3, 324_700)] {
        check(
            0x1422,
            1,
            json!({"kind":kind,"workId":id,"classIndex":1,"serial":"0","quantity":"1",
            "reserve":"100","payAsset":h32(&r.currency_asset),"startMs":"0","endMs":(T0 + 86_400_000).to_string(),
            "sellerFee":fee,"bind":id,"minKeep":"0"}),
            minimum,
        );
    }
    check(0x1425, 1, json!({"workId":id,"classIndex":1,"level":0,"quantity":"1","unitPrice":"100","fee":fee}), 496_800);
    check(0x1428, 1, json!({"sealedId":id,"commitment":id,"deposit":"500"}), 373_400);
    check(0x1429, 1, json!({"sealedId":id,"bidder":bidder,"unitBid":"120","fee":fee,"salt":id}), 414_600);
    check(
        0x142d,
        1,
        json!({"workId":id,"classIndex":1,"quantity":"1","unitPrice":"100","payAsset":h32(&r.currency_asset),
        "expiresMs":(T0 + 86_400_000).to_string(),"taker":h32(&ZERO32),"makerFee":fee,"bind":id,
        "clauses":[{"field":1,"arg":0,"lo":"0","hi":"2"}]}),
        444_100,
    );
    check(0x142e, 1, json!({"offerId":id,"serial":"1","limit":"100","takerFee":fee}), 2_184_000);
    for (n, sale, sealed) in [(1, 5_544_850, 3_187_700), (16, 5_856_850, 3_277_700)] {
        let ids: Vec<_> = (1..=n).map(|i| h32(&address_word(&[i; 20]))).collect();
        check(0x1426, 1, json!({"workId":id,"classIndex":1,"bidIds":ids}), sale);
        check(0x142a, 1, json!({"sealedId":id,"bidders":ids}), sealed);
        let entries: Vec<_> = ids.iter().map(|id| json!({"kind":1, "id":id})).collect();
        check(0x142f, 1, json!({"entries":entries}), 1_311_400);
    }
}

#[test]
fn basket_quotes_cover_new_holders_without_changing_the_admission_minimum() {
    use chain_tx::{ops::Op, work};
    let current = joint_fixture(20);
    let prior = joint_fixture(19);
    let mut incomplete = current.clone();
    incomplete.ops.swap(0, 1);
    let v = view(&current, true);
    let mut request = json!({"opType":0x142c,"opVersion":1,"principal":h32(&ZERO32),"signer":h(&KEY),
        "body":{"basketId":h32(&[7;32]),"lotSerials":[],"extraSerials":[],"minBasis":[],"limit":"200000",
                "takerFee":{"recipient":h32(&ZERO32),"bps":0,"flat":"0"}}});
    for version in [1, 2] {
        request["opVersion"] = json!(version);
        if version == 2 {
            request["body"]["minHigh"] = json!("0");
        }
        let made = build(&v, &request).unwrap();
        let tx = review(&v, &made);
        let op = if tx.op_version == 2 {
            chain_tx::envelope::wallet_form_draft(&current, tx.op_type, tx.op_version, &tx.body).unwrap()
        } else {
            Op::from_value(tx.op_type, &tx.body).unwrap()
        };
        assert_eq!(op.version(), version);
        assert_eq!(draft::draft_room(&op, &prior).unwrap(), draft::DRAFT_WORK_MARGIN);
        assert_eq!(draft::draft_room(&op, &incomplete).unwrap(), draft::DRAFT_WORK_MARGIN);
        let bytes = work::handler_bound_bytes_under(&op, &current);
        let room = draft::draft_room(&op, &current).unwrap();
        assert_eq!(room, bytes * u64::from(current.state_ru_per_byte));
        assert!(bytes >= 77_015);
        assert_eq!(tx.header.max_work, current.max_tx_work);
        assert!(tx.header.max_work >= 4_940_750);
        let signer = chain_tx::header::SigEntry {
            role: chain_tx::header::ROLE_SIGNER,
            key_type: tx.header.key_type,
            sig: vec![0; 65],
            proof: vec![],
        };
        let stored = chain_exec::tx::stored_for_admission(&v.head.state, &op, &ZERO32).unwrap();
        let bound = work::admission_bound_for_header(&op, &[signer], &current, false, &stored, &tx.header);
        assert_eq!(bound, Some(1_829_900));
        let mut smaller = request.clone();
        smaller["maxWork"] = json!((tx.header.max_work - 1).to_string());
        let refusal = build(&v, &smaller).unwrap_err();
        assert_eq!((refusal.status, refusal.code), (400, "bad_request"));
        assert!(refusal.message.contains("needs at least 6150000"));
    }
}

fn fixed_class_request() -> J {
    let id = h32(&[7; 32]);
    let zero = h32(&ZERO32);
    json!({"opType":0x1411,"opVersion":1,"principal":h32(&OWNER),"signer":h(&KEY),
        "body":{"workId":id,"role":7,"variation":1,"supplyRule":1,"cap":"10","startMs":"0","endMs":"0",
        "decisionId":zero,"unitsPerAward":"0","numbering":2,"binding":1,"saleHandler":0,"price":"0",
        "giftRule":1,"giftFee":"0","saleFloor":"0","perMintMax":0,
        "resale":{"base":0,"rateBps":0,"priceRateBps":0,"minPerSale":"0","maxPerSale":"0","termEndMs":"0"}}})
}

#[test]
fn market_reserves_at_draft_and_review() {
    use chain_tx::{
        nft_ops::{sale, supply, MARKET_LADDER_FLOOR},
        ops::Op,
        Reject,
    };
    const FLOOR: u128 = 1_000_000_000_000_000;
    assert_eq!(MARKET_LADDER_FLOOR, FLOOR);
    for version in [19, 20, 21] {
        let r = joint_fixture(version);
        let v = view(&r, true);
        let mut input = fixed_class_request();
        let template = review(&v, &build(&v, &input).unwrap());
        let Some(Op::ClassAdd(mut class)) = Op::from_value(template.op_type, &template.body) else {
            panic!("expected CLASS_ADD")
        };
        class.supply_rule = supply::MARKET;
        class.start_ms = 1;
        class.end_ms = 2;
        class.sale_handler = sale::UNIFORM;
        input["body"]["supplyRule"] = json!(supply::MARKET);
        input["body"]["startMs"] = json!("1");
        input["body"]["endMs"] = json!("2");
        input["body"]["saleHandler"] = json!(sale::UNIFORM);
        let describe = |unsigned: &J| {
            let empty = json!({"unsigned":unsigned,"signatures":[]});
            crate::api_mode::policy::describe(&v, empty.as_object().unwrap(), None)
        };
        for price in [0, 1, FLOOR - 1, FLOOR, FLOOR + 1] {
            input["body"]["price"] = json!(price.to_string());
            class.price = price;
            let op = Op::ClassAdd(class.clone());
            if matches!(version, 20 | 21) && (1..FLOOR).contains(&price) {
                let tx = SignedTx { body: op.to_value(), ..template.clone() };
                let read = describe(&json!(h(&tx.unsigned_bytes().unwrap())));
                let expected = Reject::field(codes::FIELD_BOUND, 13, 0);
                assert_eq!(op.check(&tx.header, &r), Err(expected));
                let message = draft::reject_error(expected, "").message;
                for e in [build(&v, &input).unwrap_err(), read.unwrap_err()] {
                    assert_eq!((e.status, e.code), (422, "inadmissible"));
                    assert!(e.message.starts_with(&message), "{e:?}");
                }
                continue;
            }
            let made = build(&v, &input).unwrap();
            let decoded = review(&v, &made);
            assert_eq!(decoded.body, op.to_value());
            assert_eq!(made["typedData"]["message"]["body"], input["body"]);
            let read = describe(&made["unsigned"]).unwrap();
            assert_eq!(read["ready"], false);
            assert_eq!(read["submit"], json!([]));
            if version == 19 {
                // The older schema can describe this class, but MARKET was not available.
                let expected = Reject::field(codes::BAD_ENUM, 4, 0);
                assert_eq!(op.check(&decoded.header, &r), Err(expected));
                assert_eq!(read["admission"]["code"], "0x010a");
                assert_eq!(read["admission"]["detail"], expected.detail);
            } else {
                assert_eq!(op.check(&decoded.header, &r), Ok(()));
                assert_eq!(read.get("admission"), Some(&J::Null));
            }
        }
    }
}

#[test]
fn seeded_fields_need_the_provider_at_draft_and_review() {
    use chain_tx::{ops::Op, schema::Value, Reject};
    let old = joint_fixture(19);
    let r = joint_fixture(20);
    let v = view(&r, true);
    let id = h32(&[7; 32]);
    let zero = h32(&ZERO32);
    for (op, body) in [
        (
            0x1435,
            json!({"workId":id,"classIndex":1,"source":1,"network":id,
            "facts":8,"factCategory":zero,"factScope":0,"factScopeId":zero}),
        ),
        (0x1436, json!({"workId":id,"classIndex":1,"serials":["1"]})),
    ] {
        let input = json!({"opType":op,"opVersion":1,"principal":h32(&OWNER),"signer":h(&KEY),"body":body});
        let refusal = build(&v, &input).unwrap_err();
        assert_eq!((refusal.status, refusal.code), (422, "not_admitted"));
        assert!(refusal.message.contains("seed"));
    }
    let mut class = fixed_class_request();
    let before = view(&old, true);
    review(&before, &build(&before, &class).unwrap());
    let original = review(&v, &build(&v, &class).unwrap());
    use Value::{List, Struct, Uint};
    let key = Value::b32(&[7; 32]);
    let empty = Value::b32(&ZERO32);
    for (op_type, body) in [
        (0x1435, Struct(vec![key.clone(), Uint(1), Uint(1), key.clone(), Uint(8), empty.clone(), Uint(0), empty])),
        (0x1436, Struct(vec![key, Uint(1), List(vec![Uint(1)])])),
    ] {
        let tx = SignedTx { op_type, body, ..original.clone() };
        let wire = tx.encode().unwrap();
        let err = SignedTx::decode_admitted(&wire, &r).unwrap_err();
        assert_eq!(err.code, codes::UNKNOWN_VERSION);
        assert!(draft::precheck(&v, &wire).is_err());
        assert!(send::draft_data(&tx, &r).is_none());
        let blank = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()), "signatures":[]});
        assert!(crate::api_mode::policy::describe(&v, blank.as_object().unwrap(), None).is_err());
    }
    let denied = |tx: SignedTx, request: &J, expected: Reject| {
        let op = Op::from_value(tx.op_type, &tx.body).unwrap();
        assert_eq!(op.check(&tx.header, &r), Err(expected));
        let blank = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()), "signatures":[]});
        let read = crate::api_mode::policy::describe(&v, blank.as_object().unwrap(), None);
        let message = draft::reject_error(expected, "").message;
        for err in [build(&v, request).unwrap_err(), read.unwrap_err()] {
            assert_eq!((err.status, err.code), (422, "inadmissible"));
            assert!(err.message.starts_with(&message), "{err:?}");
        }
    };
    for (variation, numbering, field) in [(2u8, 3u8, 3u32), (1, 3, 10)] {
        class["body"]["variation"] = json!(variation);
        class["body"]["numbering"] = json!(numbering);
        let mut tx = original.clone();
        let mut body = tx.body.as_struct().unwrap().to_vec();
        body[2] = Value::Uint(variation.into());
        body[9] = Value::Uint(numbering.into());
        tx.body = Value::Struct(body);
        denied(tx, &class, Reject::field(codes::BAD_ENUM, field, 0));
    }
    let clause = |field| json!({"field":field,"arg":0,"lo":"0","hi":"2"});
    let mut offer = json!({"opType":0x142d,"opVersion":1,"principal":zero,"signer":h(&KEY),
        "body":{"workId":id,"classIndex":1,"quantity":"1","unitPrice":"100","payAsset":h32(&r.currency_asset),
        "expiresMs":"1900000000000","taker":zero,"makerFee":{"recipient":zero,"bps":0,"flat":"0"},
        "bind":id,"clauses":[clause(1),clause(2)]}});
    let base = review(&v, &build(&v, &offer).unwrap());
    offer["body"]["clauses"][1] = clause(6);
    let mut body = base.body.as_struct().unwrap().to_vec();
    let mut clauses = body[9].as_list().unwrap().to_vec();
    let mut second = clauses[1].as_struct().unwrap().to_vec();
    second[0] = Value::Uint(6);
    clauses[1] = Value::Struct(second);
    body[9] = Value::List(clauses);
    denied(SignedTx { body: Value::Struct(body), ..base }, &offer, Reject::field(codes::BAD_ENUM, 10, 2));
}

#[test]
fn earned_delivery_fees_and_escrow_returns_stay_with_the_right_wallet() {
    let r = joint_fixture(20);
    let mut v = view(&r, false);
    let job = chain_tx::delivery_ops::job_id(1, &KEY);
    let k = keys::delivery_job(&job);
    let mut j = DeliveryJob {
        index: 1,
        funder: KEY,
        relayer: KEY,
        asset: r.currency_asset,
        max_amount: BALANCE,
        status: jobs::EARNED,
        pay: BALANCE,
        claim_end_ms: v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap() + 1,
        ..Default::default()
    };
    money::credit(&mut v.head.state, HolderKind::Escrow, &job, &r.currency_asset, BALANCE).unwrap();
    let refused = |v: &Views, input: &J, code: u16| {
        let e = build(v, input).unwrap_err();
        assert!(e.message.starts_with(&format!("0x{code:04X} ")), "{e:?}");
    };
    let mut input = json!({"opType":0x0d0b,"signer":h(&KEY),"body":{"jobId":h32(&job)}});
    refused(&v, &input, codes::NOT_FOUND);
    typed::put(&mut v.head.state, &k, &j).unwrap();
    let made = build(&v, &input).unwrap();
    assert_eq!(made["feePayer"], J::Null);
    review(&v, &made);
    for (mode, reference) in [(1, h32(&[19; 32])), (2, h(&[18; 20]))] {
        let mut sponsored = input.clone();
        sponsored["feeMode"] = json!(mode);
        sponsored["sponsorRef"] = json!(reference);
        refused(&v, &sponsored, codes::FEE_MODE_NOT_ALLOWED);
    }
    j.pay = 1;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refused(&v, &input, codes::FEE_UNCOVERED);
    j.pay = BALANCE;
    j.claim_end_ms = v.head.at.time_ms;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refused(&v, &input, codes::JOB_STATE);
    j.status = jobs::OPEN;
    j.relayer = [0; 20];
    j.pay = 0;
    j.claim_end_ms = 0;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    input["opType"] = json!(0x0d0c);
    let settle = build(&v, &input).unwrap();
    assert_eq!(settle["feePayer"], json!({"kind":"wallet","account":h(&KEY)}));
    review(&v, &settle);
    input["signer"] = json!(h(&[18; 20]));
    refused(&v, &input, codes::FEE_UNCOVERED);
}

#[test]
fn a_relayer_cannot_claim_when_the_first_possible_slot_is_the_cutoff() {
    let r = joint_fixture(20);
    let mut v = view(&r, true);
    let job = chain_tx::delivery_ops::job_id(1, &KEY);
    let cutoff = v.schedule.slot_start_ms(v.head.at.slot + 1).unwrap();
    assert!(v.made_ms < cutoff);
    let mut j = DeliveryJob {
        index: 1,
        funder: KEY,
        relayer: KEY,
        asset: r.currency_asset,
        max_amount: BALANCE,
        status: jobs::EARNED,
        pay: BALANCE,
        claim_end_ms: cutoff,
        ..Default::default()
    };
    let k = keys::delivery_job(&job);
    typed::put(&mut v.head.state, &k, &j).unwrap();
    let input = json!({"opType":0x0d0b,"signer":h(&KEY),"body":{"jobId":h32(&job)}});
    let refused = |v: &Views, req: &J| {
        let Err(error) = build(v, req) else { panic!("drafted a claim at its exclusive cutoff") };
        assert!(error.message.starts_with(&format!("0x{:04X} ", codes::JOB_STATE)));
    };
    refused(&v, &input);
    j.claim_end_ms += 1;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    review(&v, &build(&v, &input).unwrap());
    let mut future = input.clone();
    future["notBefore"] = json!(cutoff + 1);
    refused(&v, &future);
    v.made_ms = cutoff + 1;
    refused(&v, &input);
}
