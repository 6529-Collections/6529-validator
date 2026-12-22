//! 6529 AI's paid channels through the API (P61 "6529 AI's paid channels:
//! rule version 15"), under the channels' rule set
//! (`Rules::ai_channels_preview`: the table's rows through rule version
//! 15, which opens them, at rule version 15): every transaction of 6529
//! AI's stage 1 file that step 9 admits at rule version 15, drafted from
//! its body as the 6529 AI app sends it, to the vector's own bytes and
//! txId; the draft's refusals; `GET /v1/ops` before the channels and with
//! them; and a channel and its money read by their state keys at the
//! head, the finalized block and a pinned height.

use super::*;
use chain_tx::ai_channels;
use chain_tx::envelope::SignedTx;
use chain_tx::header::TxHeader;
use chain_tx::schema::{registry, Ty};

/// 6529 AI's stage 1 vectors, as vendored.
fn vectors() -> J {
    let path = format!("{}/../chain-tx/vectors/ai/chain-stage1-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vectors' network.
fn network(f: &J) -> B32 {
    chain_tx::hash::unhex32(f["networkId"].as_str().unwrap()).unwrap()
}

/// The views of `s` under `rules` on network `nid`, the head at `head_ms`:
/// `views_with`'s, its slot 12 starting at `head_ms`.
fn channel_views(s: &State, nid: B32, head_ms: u64, rules: Rules) -> Views {
    let genesis = head_ms - 12 * u64::from(rules.slot_ms);
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(nid).params(), 0, genesis)], nid)
        .map_rule_sets(move |_| rules.clone());
    let mut v = views_with(s, None, sched);
    v.network_id = nid;
    v
}

/// The rule set before the channels: the preview's, with the definition
/// and rule version of the table's row before theirs, which run none of
/// the three.
fn before_channels(nid: B32) -> Rules {
    let last = ai_channels::RULE_VERSION - 1;
    let mut r = Rules::ai_channels_preview(nid);
    r.define(chain_tx::versions::definition(last).unwrap());
    Rules { version: last, ..r }
}

/// Whether `v` is a transaction of one of the three.
fn is_channel_op(v: &J) -> bool {
    ["0x1010", "0x1012", "0x1013"].contains(&v["opType"].as_str().unwrap_or(""))
}

/// The first vector of `op_type` the chain accepts.
fn accepted<'a>(f: &'a J, op_type: &str) -> &'a J {
    let ok = |v: &&J| v["opType"] == op_type && v["expected"]["code"] == "0x0000";
    f["vectors"].as_array().unwrap().iter().find(ok).unwrap_or_else(|| panic!("{op_type}: no accepted vector"))
}

/// A vector's signed bytes, and the transaction they decode to.
fn signed_of(v: &J) -> (Vec<u8>, SignedTx) {
    let bytes = chain_tx::hash::unhex(v["tx"]["signedTx"].as_str().unwrap()).unwrap();
    let tx = SignedTx::decode(&bytes).unwrap();
    (bytes, tx)
}

/// A vector's body as the 6529 AI app sends it: each field by its EIP-712
/// name, a uint64 or uint128 as a decimal string, a smaller integer as a
/// number, bytes as `0x` hex ("0x" for an empty signature).
fn app_body(v: &J) -> J {
    let op = u16::from_str_radix(v["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let primary = registry().primary_type(op, 1).unwrap();
    let mut out = serde_json::Map::new();
    for (name, ty) in registry().fields(&format!("{primary}Body")).unwrap() {
        let x = &v["body"][*name];
        let j = match ty {
            Ty::Uint(bits) if *bits >= 64 => json!(x.as_u64().unwrap().to_string()),
            _ => x.clone(),
        };
        out.insert((*name).to_string(), j);
    }
    J::Object(out)
}

/// The app's draft request for vector `v`: principal zero, keyType 1, the
/// signer, the body, fee mode 3 on nonce lane 0, and the header's nonce,
/// window and maxFee; its maxWork too when `max_work`.
fn app_request(v: &J, hd: &TxHeader, max_work: bool) -> J {
    let mut r = json!({
        "opType": v["opType"],
        "principal": h32(&ZERO32),
        "keyType": 1,
        "signer": v["signer"],
        "body": app_body(v),
        "feeMode": 3,
        "nonceLane": 0,
        "nonce": hd.nonce.to_string(),
        "notBefore": hd.not_before.to_string(),
        "expiresAt": hd.expires_at.to_string(),
        "maxFee": hd.max_fee.to_string(),
    });
    if max_work {
        r["maxWork"] = json!(hd.max_work.to_string());
    }
    r
}

/// Every transaction of the three in 6529 AI's file that step 9 admits at
/// rule version 15 (its handler's result aside), drafted at its block's
/// time from the body the app sends: the draft's txId is the vector's,
/// its unsigned bytes are the vector's signed bytes up to the signature
/// list, and its typed data's primary type the vector's. With maxWork left
/// out the draft gives the vector's own, the section's least maxWork that
/// can't run out (`draft::draft_room`). The file's header of rule version
/// 8, its minTxRuleVersion stand-in's, is no draft's: a draft is at the
/// rule version in force.
#[test]
fn every_admitted_channel_vector_drafts_to_its_own_bytes() {
    let f = vectors();
    let nid = network(&f);
    let rules = Rules::ai_channels_preview(nid);
    let s = state();
    let mut drafted = 0;
    for v in f["vectors"].as_array().unwrap().iter().filter(|v| is_channel_op(v)) {
        // Refused before step 9 (one at step 1, whose signature is past the
        // CE maximum, doesn't even decode): no draft makes it.
        if !v["expected"]["refusedAtStep"].is_null() {
            continue;
        }
        let (signed, tx) = signed_of(v);
        if tx.header.rule_version != ai_channels::RULE_VERSION {
            continue;
        }
        let name = v["name"].as_str().unwrap();
        let views = channel_views(&s, nid, v["block"]["timeMs"].as_u64().unwrap(), rules.clone());
        for max_work in [true, false] {
            let req = app_request(v, &tx.header, max_work);
            let d =
                draft::build_draft(&views, req.as_object().unwrap(), None).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(d["txId"], v["tx"]["txId"], "{name}");
            let unsigned = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
            assert!(signed.starts_with(&unsigned), "{name}: the unsigned bytes");
            assert_eq!(&signed[unsigned.len()..], tx.signatures_ce().as_slice(), "{name}: then the signature list");
            assert_eq!(d["envelope"]["header"]["maxWork"], json!(tx.header.max_work.to_string()), "{name}");
            assert_eq!(d["typedData"]["primaryType"], v["tx"]["primaryType"], "{name}");
            assert_eq!(d["feePayer"]["account"], v["signer"], "{name}: the signing wallet pays");
        }
        drafted += 1;
    }
    assert_eq!(drafted, 36, "the vectors step 9 admits at rule version 15");
}

/// The draft as the app asks for it over HTTP, and what it refuses with
/// the API's own error shape: a body field it doesn't have, one it lacks,
/// a value of the wrong type or past its type, a signature past the CE
/// maximum, a maxWork below the section's least, and a rule version before
/// the channels.
#[test]
fn a_channel_draft_refuses_names_types_and_rule_versions_it_does_not_take() {
    let f = vectors();
    let nid = network(&f);
    let s = state();
    let open = accepted(&f, "0x1010");
    let (_, tx) = signed_of(open);
    let at = open["block"]["timeMs"].as_u64().unwrap();
    let hub = Hub::open(&dir("ai-channels-draft")).unwrap();
    hub.set_views(channel_views(&s, nid, at, Rules::ai_channels_preview(nid)));
    let base = app_request(open, &tx.header, true);
    let r = post(&hub, "/v1/draft", &base);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["txId"], open["tx"]["txId"]);
    // A refusal: its status, its code and its message, by HTTP.
    let refused = |req: &J| {
        let r = post(&hub, "/v1/draft", req);
        let e = r.json()["error"].clone();
        (r.status, e["code"].as_str().unwrap_or("").to_string(), e["message"].as_str().unwrap_or("").to_string())
    };
    let bad = |req: &J, says: &str| {
        let (status, code, message) = refused(req);
        assert_eq!((status, code.as_str()), (400, "bad_request"), "{says}: {message}");
        assert!(message.starts_with(says), "{says}: {message}");
    };
    let with = |field: &str, x: J| {
        let mut r = base.clone();
        r["body"][field] = x;
        r
    };
    bad(&with("deposit", json!("1")), "body: ChannelOpenBody has no field deposit");
    let mut lacking = base.clone();
    lacking["body"].as_object_mut().unwrap().remove("amount");
    bad(&lacking, "body: ChannelOpenBody needs amount");
    bad(&with("amount", json!("5.5")), "body: amount: 5.5: not a decimal integer");
    bad(&with("amount", json!(true)), "body: amount: an integer");
    bad(&with("expiresAt", json!("18446744073709551616")), "body: expiresAt: 18446744073709551616 doesn't fit uint64");
    bad(&with("keyType", json!(256)), "body: keyType: 256 doesn't fit uint8");
    bad(&with("provider", json!("0x12")), "body: provider: 0x12: 32 bytes");
    bad(&with("key", json!(h32(&[1; 32]).trim_start_matches("0x"))), "body: key:");
    // A claim's signature past 65 bytes, the CE maximum, from the claim
    // the file refuses at step 1 for it.
    let claim = accepted(&f, "0x1012");
    let (_, ctx) = signed_of(claim);
    let mut long = app_request(claim, &ctx.header, true);
    long["body"]["signature"] = json!(h(&[0x11; 66]));
    hub.set_views(channel_views(&s, nid, claim["block"]["timeMs"].as_u64().unwrap(), Rules::ai_channels_preview(nid)));
    bad(&long, "body: signature: at most 65 bytes");
    // maxWork one below the section's least for an Ed25519 opening.
    hub.set_views(channel_views(&s, nid, at, Rules::ai_channels_preview(nid)));
    let mut low = base.clone();
    low["maxWork"] = json!((tx.header.max_work - 1).to_string());
    assert_eq!(tx.header.max_work, 183_850);
    bad(&low, "maxWork 183849 is too low: this transaction needs at least 183850.");
    // Before the channels: no draft of any of the three.
    let before = before_channels(nid);
    assert!(ai_channels::OPS.iter().all(|c| !before.runs(*c, 1)));
    hub.set_views(channel_views(&s, nid, at, before));
    let (status, code, message) = refused(&base);
    assert_eq!((status, code.as_str()), (422, "not_admitted"), "{message}");
    assert_eq!(message, "rule version 14 doesn't run operation 0x1010 version 1");
}

/// `GET /v1/ops`: none of the three before the channels; from rule version
/// 15 each at opVersion 1, principal zero, its primary type and body
/// fields in order, from which a client builds the CE body of the first
/// accepted vector of each in 6529 AI's file, byte for byte.
#[test]
fn ops_lists_the_channels_from_rule_version_15() {
    let f = vectors();
    let nid = network(&f);
    let hub = Hub::open(&dir("ai-channels-ops")).unwrap();
    hub.set_views(channel_views(&state(), nid, T0, before_channels(nid)));
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    assert_eq!(ops["ruleVersion"], 14);
    let row = |ops: &J, c: u16| ops["ops"].as_array().unwrap().iter().find(|o| o["opType"] == c).cloned();
    assert!(ai_channels::OPS.iter().all(|c| row(&ops, *c).is_none()));
    hub.set_views(channel_views(&state(), nid, T0, Rules::ai_channels_preview(nid)));
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    assert_eq!(ops["ruleVersion"], 15);
    for (c, hex, name, primary, fields) in [
        (0x1010, "0x1010", "CHANNEL_OPEN", "ChannelOpen", &["provider", "amount", "expiresAt", "keyType", "key"][..]),
        (
            0x1012,
            "0x1012",
            "CHANNEL_CLAIM",
            "ChannelClaim",
            &["channelId", "cumulative", "increase", "seq", "lastReceipt", "issuedAt", "signature"][..],
        ),
        (
            0x1013,
            "0x1013",
            "CHANNEL_CLOSE_COOP",
            "ChannelCloseCoop",
            &["channelId", "finalPaid", "payerSig", "providerSig", "validUntil"][..],
        ),
    ] {
        let r = row(&ops, c).unwrap_or_else(|| panic!("{name}: not listed"));
        assert_eq!((r["name"].as_str(), r["primaryType"].as_str()), (Some(name), Some(primary)));
        assert_eq!((r["opVersion"].as_u64(), r["principalZero"].as_bool()), (Some(1), Some(true)), "{name}");
        assert!(r["variant"].is_null(), "{name}");
        let body = r["body"].as_array().unwrap();
        assert_eq!(body.iter().map(|x| x["name"].as_str().unwrap()).collect::<Vec<_>>(), fields, "{name}");
        let v = accepted(&f, hex);
        let mut ce = Vec::new();
        for x in body {
            ce.extend(ce_of(x["type"].as_str().unwrap(), &v["body"][x["name"].as_str().unwrap()]));
        }
        assert_eq!(h(&ce), v["tx"]["ceBody"].as_str().unwrap(), "{name}, {}", v["name"]);
    }
}

/// `GET /v1/state` for a channel and its money as the app reads them, by
/// their state keys (`keys::channel`, and `keys::channel_balance`, holder
/// kind 7): the records of 6529 AI's first accepted CHANNEL_OPEN, written
/// as its vector gives their bytes. At the head once the opening is in
/// it, with `value` the record's bytes and its fields by the family table;
/// at the finalized block (the default) `null` until finality reaches it;
/// a pinned height (`?height=`) as that height held it; and `null` for a
/// channel there is none of. Each read's stamp names the network.
#[test]
fn a_channel_and_its_money_read_by_state_key() {
    let f = vectors();
    let nid = network(&f);
    let open = accepted(&f, "0x1010");
    let changes = open["postState"]["changes"].as_array().unwrap();
    let channel = changes.iter().find(|c| c["family"] == "0x1204 Channel").unwrap();
    let money = changes.iter().find(|c| c["key"]["holderKind"] == 7).unwrap();
    // The change feed carries the Channel family, as it does all of 6529
    // AI's (0x12).
    assert!(super::super::feed::in_feed(ai_channels::FAMILY));
    let tx_id = chain_tx::hash::unhex32(open["tx"]["txId"].as_str().unwrap()).unwrap();
    let id = ai_channels::channel_id(&tx_id);
    let asset = chain_tx::hash::unhex32(money["key"]["assetId"].as_str().unwrap()).unwrap();
    assert_eq!(channel["stateKey"], h(&keys::channel(&id)));
    assert_eq!(money["stateKey"], h(&keys::channel_balance(&id, &asset)));
    let mut opened = state();
    for c in [channel, money] {
        let k = chain_tx::hash::unhex(c["stateKey"].as_str().unwrap()).unwrap();
        let b = chain_tx::hash::unhex(c["afterBytes"].as_str().unwrap()).unwrap();
        chain_state::state::StateWrite::set(&mut opened, &k, b).unwrap();
    }
    let at = open["block"]["timeMs"].as_u64().unwrap();
    let views = |finalized: &State, head: &State, heights: (u64, u64)| {
        let mut v = channel_views(finalized, nid, at, Rules::ai_channels_preview(nid));
        v.head.state = head.fork();
        (v.finalized.at.height, v.head.at.height) = heights;
        v
    };
    let hub = Hub::open(&dir("ai-channels-state")).unwrap();
    // Before the opening, then with it at the head only.
    hub.set_views(views(&state(), &state(), (10, 12)));
    hub.set_views(views(&state(), &opened, (20, 22)));
    let read = |key: &J, q: &str| ok(&hub, &format!("/v1/state/{}{q}", key.as_str().unwrap()));
    let head = read(&channel["stateKey"], "?at=head");
    assert_eq!((head["read"]["at"].as_str(), head["read"]["height"].as_u64()), (Some("head"), Some(22)));
    assert_eq!(head["read"]["network"], h32(&nid));
    let d = &head["data"];
    assert_eq!((d["family"].as_str(), d["name"].as_str()), (Some("0x1204"), Some("Channel")));
    assert_eq!(d["value"], channel["afterBytes"]);
    assert_eq!(d["keyFields"]["channelId"], h32(&id));
    let fields = &d["valueFields"];
    assert_eq!(fields["payer"], channel["after"]["payer"]);
    assert_eq!(fields["provider"], open["body"]["provider"]);
    assert_eq!((fields["deposited"].as_str(), fields["paid"].as_str()), (Some("5000000000000000000"), Some("0")));
    assert_eq!((fields["keyType"].as_u64(), fields["key"].clone()), (Some(2), open["body"]["key"].clone()));
    assert_eq!(fields["settleAt"], channel["after"]["settleAt"].to_string());
    let held = read(&money["stateKey"], "?at=head")["data"].clone();
    assert_eq!((held["family"].as_str(), held["value"].clone()), (Some("0x0901"), money["afterBytes"].clone()));
    assert_eq!(held["keyFields"]["holderKind"], 7);
    assert_eq!(held["keyFields"]["holder"], h32(&id));
    assert_eq!(held["valueFields"]["amount"], "5000000000000000000");
    // The finalized block, by default and by name: none yet.
    for q in ["", "?at=finalized"] {
        let fin = read(&channel["stateKey"], q);
        assert_eq!((fin["read"]["at"].as_str(), fin["read"]["height"].as_u64()), (Some("finalized"), Some(20)), "{q}");
        assert!(fin["data"]["value"].is_null(), "{q}");
        assert!(read(&money["stateKey"], q)["data"]["value"].is_null(), "{q}");
    }
    // Finality reaches it: each height as it was held.
    hub.set_views(views(&opened, &opened, (30, 32)));
    assert_eq!(read(&channel["stateKey"], "")["data"]["value"], channel["afterBytes"]);
    for (height, there) in [(10, false), (12, false), (20, false), (22, true), (30, true)] {
        let r = read(&channel["stateKey"], &format!("?height={height}"));
        assert_eq!(r["read"]["height"], height);
        assert_eq!(!r["data"]["value"].is_null(), there, "height {height}");
    }
    // A channel there is none of: its record null, at either side.
    let none = J::String(h(&keys::channel(&[9; 32])));
    for q in ["", "?at=head"] {
        let r = read(&none, q);
        assert!(r["data"]["value"].is_null() && r["data"]["valueFields"].is_null(), "{q}");
        assert_eq!(r["data"]["name"], "Channel");
    }
}

/// One draft through `/v1/draft` at the head of `s` under the channels'
/// rule set, signed by `w`, run through steps 1 to 8 with its signature
/// checked and then step 9 and its handler, a second after the head, and
/// applied. Its draft's maxWork must be the section's least for its body
/// (`work::ai_channels::least_max_work`), and the run must pass within it.
fn run_channel_draft(hub: &Hub, s: &mut State, req: J, w: &Wallet, rules: &Rules) -> chain_tx::envelope::Admitted {
    use chain_exec::params::{Block, Env, Params};
    let views = channel_views(s, rules.network_id, T0, rules.clone());
    let epochs = chain_exec::EpochClock::of(&views.schedule).unwrap();
    hub.set_views(views);
    let what = req["opType"].as_str().unwrap().to_string();
    let r = post(hub, "/v1/draft", &req);
    assert_eq!(r.status, 200, "{what}: {}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(&[w.entry(&tx_id)], &mut whole);
    let block = Block { height: 13, time_ms: T0 + 1_000 };
    let (a, signers) = chain_exec::tx::admit_signed_at(&*s, &whole, rules, &block, &chain_tx::sig::Native)
        .unwrap_or_else(|f| panic!("{what}: steps 1 to 8: {f:?}"));
    let floor = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, rules, false).unwrap();
    let least = if a.tx.op_type == 0x0101 {
        floor + draft::DRAFT_WORK_MARGIN
    } else {
        chain_tx::work::ai_channels::least_max_work(&a.op, &a.tx.signatures, rules).unwrap()
    };
    assert_eq!(a.tx.header.max_work, least, "{what}: the draft's maxWork");
    let params = Params { epochs, ..Params::new(rules.clone()) };
    let held = held_lists();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let e = match chain_exec::tx::execute_signed(&*s, &env, &a, &signers.cosigners).unwrap() {
        chain_exec::TxOutcome::Executed(e) => e,
        chain_exec::TxOutcome::Inadmissible(r) => panic!("{what}: step 9 refused it: {r:?}"),
    };
    assert_eq!((e.code, e.detail), (0, 0), "{what}: ruUsed {} of maxWork {least}", e.ru_used);
    assert!(e.ru_used <= least, "{what}: ruUsed {} past maxWork {least}", e.ru_used);
    use chain_econ::fees::{header_field, FEE_UNCOVERED};
    use chain_exec::{
        fees::{BlockFees, FeeStep},
        money, TxOutcome,
    };
    use chain_state::keys::HolderKind;
    let pricing = chain_node::read::fee_rules_of(rules).unwrap();
    let base = crate::fees::floors(&pricing);
    let block_fees = BlockFees { fee_rules: &pricing, base_fees: base, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
    let cap = a.tx.header.max_fee;
    let worst = d["fee"]["worst"].as_str().unwrap().parse::<u128>().unwrap();
    assert_eq!(d["fee"]["sizeBytes"], json!(whole.len()));
    assert_eq!(d["fee"]["maxWork"], least.to_string());
    assert_eq!(d["fee"]["maxFee"], cap.to_string());
    assert_eq!(d["envelope"]["header"]["maxFee"], cap.to_string());
    assert_eq!(cap, node_api::chain::transfer_most(node_api::chain::Amount(worst)).0);
    // Hold the wire fixed while changing the payer balance, then let the
    // node draft an explicit fee limit. The charged fork is never applied.
    let charged = |state: &State, bytes: &[u8]| {
        let (admitted, checked) =
            chain_exec::tx::admit_signed_at(state, bytes, rules, &env.block, &chain_tx::sig::Native).unwrap();
        let step = FeeStep::new(&block_fees, checked.fee_allowance, rules);
        let fork = Env { entry_ordinal: &chain_exec::EntryOrdinal::new(), ..env };
        let outcome = chain_exec::tx::execute_charged(state, &fork, &admitted, &checked.cosigners, &step).unwrap();
        (outcome, step.terms())
    };
    let (paid, terms) = charged(s, &whole);
    let TxOutcome::Executed(paid) = paid else { panic!("{what} {paid:?}") };
    let charge = paid.fee.unwrap();
    let terms = terms.unwrap();
    assert_eq!(terms.worst(), worst);
    assert_eq!(paid.code, 0);
    assert_eq!(charge.charge + charge.refund, terms.reserve());
    assert!(charge.charge <= worst && worst <= cap);
    let mut short = s.copy_full();
    let address = &a.tx.header.key_id;
    let cur = &rules.currency_asset;
    let had = money::balance(s, HolderKind::Address, address, cur).unwrap();
    money::debit(&mut short, HolderKind::Address, address, cur, had - (worst - 1)).unwrap();
    let TxOutcome::Inadmissible(r) = charged(&short, &whole).0 else { panic!("short balance accepted") };
    assert_eq!((r.code, r.detail), (FEE_UNCOVERED, 0));
    for limit in [worst - 1, worst] {
        let mut request = req.clone();
        request["maxFee"] = json!(limit.to_string());
        let response = post(hub, "/v1/draft", &request);
        assert_eq!(response.status, 200);
        let offered = &response.json()["data"];
        assert_eq!(offered["fee"]["maxFee"], limit.to_string());
        assert_eq!(offered["envelope"]["header"]["maxFee"], limit.to_string());
        let id = chain_tx::hash::unhex32(offered["txId"].as_str().unwrap()).unwrap();
        let mut bytes = chain_tx::hash::unhex(offered["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[w.entry(&id)], &mut bytes);
        let outcome = charged(s, &bytes).0;
        if limit == worst {
            let TxOutcome::Executed(ok) = outcome else { panic!("{what}: {outcome:?}") };
            assert_eq!(ok.code, 0);
            assert_eq!(ok.fee.unwrap().charge, charge.charge);
        } else {
            let TxOutcome::Inadmissible(r) = outcome else { panic!("short cap accepted") };
            assert_eq!((r.code, r.detail), (FEE_UNCOVERED, header_field(13)));
        }
    }
    let ask = |work: u64| {
        let mut body = req.clone();
        body["maxWork"] = json!(work.to_string());
        post(hub, "/v1/draft", &body)
    };
    assert_eq!(ask(least - 1).status, 400);
    assert_eq!(ask(least).json()["data"]["unsigned"], d["unsigned"]);
    assert_eq!(ask(rules.max_tx_work).status, 200);
    assert_eq!(ask(rules.max_tx_work + 1).status, 400);
    assert_eq!(ask(u64::MAX).status, 400);
    println!(
        "CHANNEL_FEE {what} floor={floor} used={} signed={least} paid={} worst={worst} cap={cap}",
        paid.ru_used, charge.charge
    );
    s.apply(&e.diff).unwrap();
    a
}

/// The channel's life through API mode as the 6529 AI app and its
/// provider drive it: the buyer opens a channel under an Ed25519 voucher
/// key, the provider claims a voucher of 1.5, then closes at 2 with the
/// voucher key's signature, each drafted with the default maxWork, the
/// section's least. After each, the transaction route's fields and what
/// `/v1/state` reads at the head: the Channel and its money (holder kind
/// 7), then neither once it is closed.
#[test]
fn a_channel_opens_pays_and_closes_through_the_api() {
    channel_lifecycle(Rules::ai_channels_preview(NID));
}

#[test]
fn extended_channel_drafts_cover_handler_work() {
    let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(delta) = chain_tx::versions::entry_params(v) {
            r.apply_params(&delta).unwrap();
        }
    }
    assert!(chain_tx::ai_payments::extended(&r));
    use chain_tx::ai_channels::{ChannelClaim, ChannelCloseCoop};
    use chain_tx::ops::Op;
    use chain_tx::work::ai_channels::{CLAIM_WORST_STATE, CLOSE_WORST_STATE, SIG_64, SIG_65};
    let growth = u64::from(r.state_ru_per_byte);
    let reads = chain_tx::work::TrialQuotes::W1.payment_reads;
    for (width, work) in [(0, 0), (64, SIG_64), (65, SIG_65)] {
        let claim = Op::ChannelClaim(ChannelClaim { signature: vec![0; width], ..Default::default() });
        let close = Op::ChannelCloseCoop(ChannelCloseCoop { payer_sig: vec![0; width], ..Default::default() });
        for (op, bytes) in [(claim, CLAIM_WORST_STATE), (close, CLOSE_WORST_STATE)] {
            assert_eq!(draft::draft_room(&op, &r).unwrap(), reads + 7 * work + bytes * growth);
        }
    }
    channel_lifecycle(r);
}

fn channel_lifecycle(rules: Rules) {
    use chain_exec::typed::{Provider, ServingKeyOwner};
    use chain_state::keys::HolderKind;
    use chain_tx::ai_ops::{offer, status};
    const ONE: u128 = 1_000_000_000_000_000_000;
    let cur = rules.currency_asset;
    let buyer = Wallet::from_seed(b"api channels buyer");
    let provider = Wallet::from_seed(b"api channels provider");
    let voucher = chain_tx::testing::SessionKey::from_seed(b"api channels voucher key");
    let serving = chain_tx::testing::SessionKey::from_seed(b"api channels serving key");
    let p = provider.key_id();
    let mut s = state();
    let listed =
        Provider { version: 1, status: status::ACTIVE, offers: offer::INFERENCE, keys: vec![0], ..Provider::default() };
    typed::put(&mut s, &keys::provider(&p), &listed).unwrap();
    typed::put(&mut s, &keys::serving_key_owner(&serving.public_key()), &ServingKeyOwner { provider: p, key_index: 0 })
        .unwrap();
    // Each funded as a transfer funds an address: its Balance and its
    // ADDRESS number, which the channel's payments to it then find.
    chain_exec::money::credit_unbound(&mut s, &buyer.address(), &cur, 20 * ONE, 3).unwrap();
    chain_exec::money::credit_unbound(&mut s, &provider.address(), &cur, ONE, 3).unwrap();
    let extended = chain_tx::ai_payments::extended(&rules);
    let hub = Hub::open(&dir(if extended { "channels-extended" } else { "ai-channels-life" })).unwrap();
    if extended {
        use chain_exec::params::{Block, Env, Params};
        let block = Block { height: 12, time_ms: T0 };
        let params = Params::new(rules.clone());
        let env = Env { block, params: &params, tdh: &held_lists(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let migration = chain_exec::handlers::ai_payments::legacy::run(&mut s, &env, 2_000_000).unwrap();
        assert!(migration.finished);
        let create = json!({ "opType": "IDENTITY_CREATE", "signer": h(&buyer.address()),
                             "body": { "handle": "", "profileDocCid": "0x" } });
        run_channel_draft(&hub, &mut s.copy_full(), create, &buyer, &rules);
    }
    let read_op = |a: &chain_tx::envelope::Admitted| {
        crate::tx_ops::read(&a.tx.encode().unwrap(), &a.tx_id).and_then(|(op, _)| op).expect("its fields")
    };
    let at_head = |hub: &Hub, s: &State, key: &[u8]| {
        hub.set_views(channel_views(s, rules.network_id, T0, rules.clone()));
        ok(hub, &format!("/v1/state/{}?at=head", h(key)))["data"].clone()
    };
    // The opening: 5 for 30 days.
    let body = json!({ "provider": h32(&p), "amount": (5 * ONE).to_string(),
                       "expiresAt": (T0 + 30 * 86_400_000).to_string(), "keyType": 2,
                       "key": h32(&voucher.public_key()) });
    let req = json!({ "opType": "0x1010", "principal": h32(&ZERO32), "keyType": 1, "signer": h(&buyer.address()),
                      "body": body });
    let a = run_channel_draft(&hub, &mut s, req, &buyer, &rules);
    let id = ai_channels::channel_id(&a.tx_id);
    let op = read_op(&a);
    assert_eq!((op.kind.as_str(), op.fields["channel"].as_str()), ("channel_open", Some(h32(&id).as_str())));
    let ch = at_head(&hub, &s, &keys::channel(&id));
    let fields = &ch["valueFields"];
    assert_eq!((fields["deposited"].as_str(), fields["paid"].as_str()), (Some("5000000000000000000"), Some("0")));
    assert_eq!(fields["payer"], h32(&buyer.key_id()));
    let money = at_head(&hub, &s, &keys::channel_balance(&id, &cur));
    assert_eq!(money["valueFields"]["amount"], (5 * ONE).to_string());
    // The provider's claim of a voucher of 1.5, dated at the head.
    let mut claim = ai_channels::ChannelClaim {
        channel_id: id,
        cumulative: 3 * ONE / 2,
        increase: 3 * ONE / 2,
        seq: 1,
        last_receipt: ZERO32,
        issued_at: T0,
        signature: vec![],
    };
    claim.signature = voucher.sign(&ai_channels::voucher_digest(&rules.network_id, &p, &claim).unwrap()).to_vec();
    let body = json!({ "channelId": h32(&id), "cumulative": claim.cumulative.to_string(),
                       "increase": claim.increase.to_string(), "seq": "1", "lastReceipt": h32(&ZERO32),
                       "issuedAt": T0.to_string(), "signature": h(&claim.signature) });
    let req = json!({ "opType": "0x1012", "principal": h32(&ZERO32), "keyType": 1, "signer": h(&provider.address()),
                      "body": body });
    let a = run_channel_draft(&hub, &mut s, req, &provider, &rules);
    assert_eq!(read_op(&a).fields["cumulative"], "1500000000000000000");
    let ch = at_head(&hub, &s, &keys::channel(&id));
    assert_eq!(ch["valueFields"]["paid"], "1500000000000000000");
    assert_eq!(at_head(&hub, &s, &keys::channel_balance(&id, &cur))["valueFields"]["amount"], "3500000000000000000");
    // The provider's close at 2, the voucher key's signature with it.
    let mut close = ai_channels::ChannelCloseCoop {
        channel_id: id,
        final_paid: 2 * ONE,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until: T0 + 3_600_000,
    };
    close.payer_sig = voucher.sign(&ai_channels::close_digest(&rules.network_id, &p, &close).unwrap()).to_vec();
    let body = json!({ "channelId": h32(&id), "finalPaid": close.final_paid.to_string(),
                       "payerSig": h(&close.payer_sig), "providerSig": "0x",
                       "validUntil": close.valid_until.to_string() });
    let req = json!({ "opType": "0x1013", "principal": h32(&ZERO32), "keyType": 1, "signer": h(&provider.address()),
                      "body": body });
    let a = run_channel_draft(&hub, &mut s, req, &provider, &rules);
    assert_eq!(read_op(&a).fields["provider_sig"], J::Null);
    for key in [keys::channel(&id), keys::channel_balance(&id, &cur)] {
        assert!(at_head(&hub, &s, &key)["value"].is_null(), "{}: gone with the close", h(&key));
    }
    // The money at the addresses: the buyer 20 less the 5 locked, then the
    // 3 the provider didn't take back; the provider its 1 and the 2 it
    // took. (A block charges each transaction's fee: this run of steps 1
    // to 9 and the handlers leaves it out.)
    let at = |w: &Wallet| chain_exec::money::balance(&s, HolderKind::Address, &w.key_id(), &cur).unwrap();
    assert_eq!((at(&buyer), at(&provider)), (18 * ONE, 3 * ONE));
}

/// A body field's CE from its type as `/v1/ops` names it and its value as
/// the vectors give it: the types the three bodies use.
fn ce_of(ty: &str, v: &J) -> Vec<u8> {
    let n = || u128::from(v.as_u64().unwrap());
    match ty {
        "bytes32" => chain_tx::hash::unhex(v.as_str().unwrap()).unwrap(),
        "bytes" => {
            let b = chain_tx::hash::unhex(v.as_str().unwrap()).unwrap();
            [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], &b].concat()
        }
        "uint8" => vec![u8::try_from(n()).unwrap()],
        "uint64" => u64::try_from(n()).unwrap().to_be_bytes().to_vec(),
        "uint128" => n().to_be_bytes().to_vec(),
        t => panic!("no CE here for {t}"),
    }
}
