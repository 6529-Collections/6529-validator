//! Test the wallet catalogue against each table and the exact signatures
//! returned by callers. Shape checks do not assert authority or execution.
use super::*;
use chain_tx::{
    approvals,
    hash::{keccak256_parts, unhex32},
    header::TxHeader,
    schema::{Ty, Value},
    versions,
};
mod executed;

fn number(j: &J) -> u16 {
    u16::try_from(j.as_u64().unwrap()).unwrap()
}

fn check_catalogue(views: &Views) -> J {
    let r = views.schedule.rules_at(views.head.at.slot + 1).unwrap();
    let list = draft::ops_json(views).unwrap();
    assert_eq!(list["ruleVersion"], r.version);
    let forms: Vec<_> =
        list["ops"].as_array().unwrap().iter().map(|row| (number(&row["opType"]), number(&row["opVersion"]))).collect();
    let missing: Vec<_> = r.ops.iter().filter(|f| !forms.contains(f)).collect();
    assert!(missing.is_empty(), "v{} missing {missing:x?}", r.version);
    assert_eq!(forms, r.ops);
    for &(op, _) in &actions::definition().ops {
        for v in [0, 1, 2, 3, 4, 5, u16::MAX] {
            assert_eq!(
                draft::check_op(r, op, v).is_ok(),
                r.accepts_op(op, v) && approvals::runs(r, op, v),
                "v{} {op:04X}.{v}",
                r.version
            );
        }
    }
    list
}

#[test]
fn catalogue_at_each_activation() {
    let w = Wallet::from_seed(b"catalogue");
    let mut v = views(&w, calendar().entries().last().unwrap().activation_slot);
    for e in calendar().entries().iter().skip(1) {
        for slot in [e.activation_slot - 1, e.activation_slot] {
            v.head.at.slot = slot - 1;
            let list = check_catalogue(&v);
            println!("OPS|{slot}|{}|{}", list["ruleVersion"], list["ops"].as_array().unwrap().len());
        }
    }
}

fn check_wallet(tx: &SignedTx, r: &Rules, wire: &[u8], id: &B32) -> J {
    let primary = tx.primary_type().unwrap();
    let data = send::draft_data(tx, r).unwrap_or_else(|| panic!("no display {primary}"));
    assert_eq!(
        data["domain"],
        json!({"name":envelope::DOMAIN_NAME,"version":envelope::DOMAIN_VERSION,"salt":h32(&r.network_id)})
    );
    assert_eq!(data["primaryType"], primary);
    let reg = if r.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1 && actions::active(r) {
        tx.action_registry(r).expect("operation on the registered first chain schedule")
    } else if !r.joint_19() {
        chain_tx::schema::devnet_registry()
    } else if tx.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1 {
        assert_eq!(tx.network_id, r.network_id);
        envelope::champion_registry_in(&tx.network_id, r.version, tx.op_type, tx.op_version, Some(r))
            .or_else(|| {
                envelope::wallet_form_registry_in(&tx.network_id, r.version, tx.op_type, tx.op_version, Some(r))
                    .unwrap()
            })
            .unwrap_or_else(|| chain_tx::schema::devnet_registry())
    } else {
        tx.rehearsal_registry(r).unwrap()
    };
    let read = crate::api_mode::json::from_json(reg, &Ty::Struct(primary), &data["message"])
        .unwrap_or_else(|e| panic!("typed {primary} {e}"));
    assert_eq!(read, Value::Struct(vec![tx.header.to_value(), tx.payload().unwrap().clone()]));
    let digest = reg.hash_struct(primary, &read).unwrap();
    assert_eq!(keccak256_parts(&[b"\x19\x01", &envelope::domain_separator(&r.network_id), &digest]), *id);
    check_split(tx, r, wire);
    data
}

fn split_input(tx: &SignedTx, unsigned: &J) -> J {
    let entries: Vec<_> = tx
        .signatures
        .iter()
        .map(|s| {
            json!({
                "role":s.role,"keyType":s.key_type,"sig":h(&s.sig),"proof":h(&s.proof)
            })
        })
        .collect();
    json!({"unsigned":unsigned,"signatures":entries})
}

fn check_split(tx: &SignedTx, r: &Rules, wire: &[u8]) {
    let primary = tx.primary_type().unwrap();
    let split = split_input(tx, &json!(h(&tx.unsigned_bytes().unwrap())));
    let signed =
        draft::signed_bytes_at(split.as_object().unwrap(), Some(r)).unwrap_or_else(|e| panic!("split {primary} {e:?}"));
    assert!(signed == wire, "signature list changed {primary}");
    assert!(SignedTx::decode_admitted(wire, r).unwrap() == *tx);
}

#[test]
fn extended_wallets_use_the_selected_pair_only_after_the_switch() {
    let w = Wallet::from_seed(b"trial extension signer");
    let boundary = calendar().entries().last().unwrap().activation_slot;
    let v = views(&w, boundary);
    let prior = v.schedule.rules_at(boundary - 1).unwrap();
    let r = v.schedule.rules_at(boundary).unwrap();
    let list = check_catalogue(&v);
    for &(code, version) in &r.ops {
        if prior.runs(code, version) || version == 1 && actions::DIRECT.contains(&code) {
            continue;
        }
        let row =
            list["ops"].as_array().unwrap().iter().find(|x| x["opType"] == code && x["opVersion"] == version).unwrap();
        let primary = row["primaryType"].as_str().unwrap();
        let mut tx = SignedTx {
            network_id: actions::NET,
            op_type: code,
            op_version: version,
            header: TxHeader {
                rule_version: r.version,
                key_type: 1,
                key_id: w.key_id(),
                principal: [17; 32],
                fee_mode: 3,
                ..Default::default()
            },
            body: Value::Struct(Vec::new()),
            signatures: Vec::new(),
        };
        // Empty field values exercise the wire shape alone. Real admission
        // and execution use the signed requests in the scenario log.
        let reg = tx.rehearsal_registry(r).unwrap();
        tx.body = reg.zero(&reg.fields(primary).unwrap()[1].1);
        assert_eq!(tx.primary_type(), Some(primary));
        if version > 1 {
            let revision =
                envelope::wallet_form_registry_in(&actions::NET, r.version, code, version, Some(r)).unwrap().unwrap();
            assert_eq!(revision.primary_type(code, version), Some(primary));
            assert!(envelope::wallet_form_registry_in(&actions::NET, r.version, code, version, None).is_err());
            assert!(envelope::wallet_form_registry_in(&actions::NET, r.version, code, version, Some(prior)).is_err());
        }
        let id = tx.tx_id().unwrap_or_else(|e| panic!("{primary} {e:?}"));
        tx.signatures.push(w.entry(&id));
        let wire = tx.encode().unwrap();
        check_split(&tx, r, &wire);
        assert!(draft::check_op(prior, code, version).is_err());
        assert!(tx.rehearsal_registry(prior).is_none());
        assert!(envelope::admit(&wire, prior).is_err());
        println!("EXTENDED_SHAPE|{code:04X}|{version}|{primary}|{}", h32(&id));
    }
}

#[test]
fn only_the_earned_job_or_eligible_escrow_covers_its_fee() {
    use chain_exec::{jobs, typed::DeliveryJob};
    use keys::HolderKind;
    let w = Wallet::from_seed(b"trial job participant");
    let slot = calendar().entries().last().unwrap().activation_slot;
    let mut v = views(&w, slot);
    let r = v.schedule.rules_at(slot).unwrap();
    let currency = r.currency_asset;
    let now = v.schedule.slot_start_ms(slot).unwrap();
    let own = money::balance(&v.head.state, HolderKind::Address, &w.key_id(), &currency).unwrap();
    money::debit(&mut v.head.state, HolderKind::Address, &w.key_id(), &currency, own).unwrap();
    let job = chain_tx::delivery_ops::job_id(1, &w.address());
    let k = keys::delivery_job(&job);
    let mut j = DeliveryJob {
        index: 1,
        funder: w.address(),
        relayer: w.address(),
        asset: currency,
        max_amount: own,
        status: jobs::EARNED,
        pay: own,
        claim_end_ms: now + 1,
        ..Default::default()
    };
    money::credit(&mut v.head.state, HolderKind::Escrow, &job, &currency, own).unwrap();
    typed::put(&mut v.head.state, &k, &j).unwrap();
    let mut input = json!({"opType":0x0D0B, "signer": h(&w.address()),"body":{"jobId":h32(&job)}});
    let build = |v: &Views, j: &J| draft::build_draft(v, j.as_object().unwrap(), None);
    let refuse = |v: &Views, j: &J, code: u16| {
        let e = build(v, j).unwrap_err();
        assert!(e.message.starts_with(&format!("0x{code:04X} ")), "{e:?}");
    };
    let made = build(&v, &input).unwrap();
    assert_eq!(made["feePayer"], J::Null);
    check_review(&v, &made);
    for (mode, reference) in [(1, h32(&[19; 32])), (2, h(&[18; 20]))] {
        let mut sponsored = input.clone();
        sponsored["feeMode"] = json!(mode);
        sponsored["sponsorRef"] = json!(reference);
        refuse(&v, &sponsored, chain_tx::codes::FEE_MODE_NOT_ALLOWED);
    }
    j.pay = 1;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refuse(&v, &input, chain_tx::codes::FEE_UNCOVERED);
    j.pay = own;
    j.relayer = [39; 20];
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refuse(&v, &input, chain_tx::codes::NOT_RELAYER);
    j.relayer = w.address();
    j.claim_end_ms = v.head.at.time_ms;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refuse(&v, &input, chain_tx::codes::JOB_STATE);
    // The entry is gone. Only its original funder can count this return.
    input["opType"] = json!(0x0D0C);
    j.status = jobs::OPEN;
    j.pay = 0;
    j.relayer = [0; 20];
    j.claim_end_ms = 0;
    typed::put(&mut v.head.state, &k, &j).unwrap();
    let settle = build(&v, &input).unwrap();
    assert_eq!(settle["feePayer"], json!({"kind":"wallet","account":h(&w.address())}));
    check_review(&v, &settle);
    input["signer"] = json!(h(&[18; 20]));
    refuse(&v, &input, chain_tx::codes::FEE_UNCOVERED);
    input["signer"] = json!(h(&w.address()));
    j.asset = [99; 32];
    typed::put(&mut v.head.state, &k, &j).unwrap();
    refuse(&v, &input, chain_tx::codes::FEE_UNCOVERED);
}

#[test]
fn mint_with_authority_uses_its_own_wallet_form() {
    let w = Wallet::from_seed(b"test mint with authority");
    let boundary = calendar().entries().last().unwrap().activation_slot;
    let v = views(&w, boundary);
    let before = views(&w, boundary - 1);
    let r = v.schedule.rules_at(boundary).unwrap();
    let body = Value::Struct(vec![
        Value::b32(&[13; 32]),
        Value::Uint(1),
        Value::List(vec![Value::Struct(vec![Value::Uint(2), Value::b32(&w.key_id()), Value::Uint(1)])]),
        Value::Uint(0),
        Value::Uint(0),
        Value::Uint(0),
        chain_tx::beyond::authority::empty(),
    ]);
    let tx = SignedTx {
        network_id: actions::NET,
        op_type: 0x1408,
        op_version: 2,
        header: TxHeader {
            rule_version: r.version,
            key_type: 1,
            key_id: w.key_id(),
            principal: [17; 32],
            fee_mode: 3,
            ..Default::default()
        },
        body,
        signatures: Vec::new(),
    };
    let typed = send::draft_data(&tx, r).unwrap();
    let request = json!({"opType":0x1408,"opVersion":2,"principal":h32(&[17;32]),"signer":h(&w.address()),"body":typed["message"]["body"]});
    let o = request.as_object().unwrap();
    assert!(draft::build_draft(&before, o, None).is_err());
    let made = draft::build_draft(&v, o, None).unwrap();
    check_review(&v, &made);
    let id = unhex32(made["txId"].as_str().unwrap()).unwrap();
    let signed = json!({"unsigned":made["unsigned"],"signatures":[{"sig":h(&w.sign(&id))}]});
    let bytes = draft::signed_bytes_at(signed.as_object().unwrap(), Some(r)).unwrap();
    let accepted = draft::precheck(&v, &bytes).unwrap();
    assert_eq!(accepted.tx.body, tx.body);
    assert_eq!(check_wallet(&accepted.tx, r, &bytes, &id), made["typedData"]);
    assert!(draft::precheck(&before, &bytes).is_err());
    let summary = tx_ops::read_indexed(&bytes, &id, tx.op_type, Some(r)).unwrap().0.unwrap();
    assert_eq!(summary.fields["workId"], request["body"]["workId"]);
    assert!(!summary.fields.contains_key("auth"));
    assert!(tx_ops::read_indexed(&bytes, &ZERO32, tx.op_type, Some(r)).is_none());
}

fn check_case(w: &Wallet, r: &Rules, row: &J, case: &J, voted: Option<&Value>) {
    let (op_type, op_version) = (number(&row["opType"]), number(&row["opVersion"]));
    let mut tx = SignedTx {
        network_id: actions::NET,
        op_type,
        op_version,
        header: TxHeader {
            rule_version: r.version,
            key_type: 1,
            key_id: w.key_id(),
            fee_mode: 3,
            max_work: r.max_tx_work,
            max_fee: 20_000_000_000_000_000_000,
            ..Default::default()
        },
        body: Value::Struct(vec![]),
        signatures: vec![],
    };
    let reg = if r.joint_19() { tx.rehearsal_registry(r).unwrap() } else { chain_tx::schema::devnet_registry() };
    let primary = case["primaryType"].as_str().unwrap();
    let mut body = reg.zero(&reg.fields(primary).unwrap()[1].1);
    if row["variant"]["caseType"] == "pair" {
        let Value::Struct(parts) = &mut body else { unreachable!() };
        parts[2] = Value::Uint(number(&case["opType"]).into());
        parts[3] = Value::Uint(number(&case["opVersion"]).into());
    } else if row["variant"]["caseType"] == "uint16" {
        body = Value::Struct(vec![Value::Uint(number(&case["variantCase"]).into()), body]);
    }
    // The split wallet path rejects structurally empty champion proofs.
    // Use the exercise's shaped fields without claiming committee approval.
    match (op_type, op_version) {
        (0x1112, 3) => {
            let Value::Struct(parts) = &mut body else { unreachable!() };
            let mut approval = vec![0x25; 1011];
            approval[0] = 3;
            for i in [0, 4, 5, 6] {
                parts[i] = Value::b32(&[7; 32]);
            }
            parts[2] = Value::Uint(1);
            parts[3] = Value::Uint(2);
            parts[7] = Value::Bytes(approval);
        }
        (0x1103, 4) => body = voted.unwrap().clone(),
        (0x1103, 3) => {
            let f = voted.unwrap().as_struct().unwrap();
            body = Value::Struct(vec![
                f[1].clone(),
                f[26].clone(),
                Value::Bytes(vec![255; 4]),
                f[29].clone(),
                Value::Bytes(vec![5; 170]),
                f[27].clone(),
            ]);
        }
        (0x110d, 2) => {
            let mut bytes = vec![1, 2];
            bytes.extend(r.network_id);
            bytes.extend([0x91; 32]);
            bytes.extend([0x22; 32]);
            bytes.extend(0u64.to_be_bytes());
            bytes.extend([9; 32]);
            bytes.extend(2u32.to_be_bytes());
            bytes.extend([5; 32]);
            body = Value::Struct(vec![Value::Bytes(bytes)]);
        }
        _ => {}
    }
    tx.body = body;
    assert_eq!(tx.primary_type(), Some(primary), "{op_type:04X}.{op_version}");
    let id = tx.tx_id().unwrap();
    let entry = w.entry(&id);
    assert_eq!(
        chain_tx::sig::wallet_signer(&Native, &id, entry.key_type, &entry.sig, &entry.proof).unwrap(),
        w.address()
    );
    tx.signatures.push(entry);
    let bytes = tx.encode().unwrap();
    if op_type == approvals::APPROVAL_PROVE {
        assert!(draft::check_op(r, op_type, op_version).is_err());
        assert!(SignedTx::decode_admitted(&bytes, r).is_err());
        let mut open = r.clone();
        open.approvals_contract = approvals::APPROVALS_CONTRACT;
        assert_eq!(SignedTx::decode_admitted(&bytes, &open).unwrap(), tx);
        println!("CLOSED|{}|{op_type:04X}|{op_version}|{primary}", r.version);
        return;
    }
    let data = check_wallet(&tx, r, &bytes, &id);
    assert_eq!(case["body"], data["types"][format!("{primary}Body")], "{primary}");
    let mut extended = bytes;
    extended.push(0);
    assert!(SignedTx::decode_admitted(&extended, r).is_err());
    println!("WALLET|{}|{op_type:04X}|{op_version}|{primary}|{}", r.version, h32(&id));
}

#[test]
fn earlier_forms_at_their_first_slot() {
    let w = Wallet::from_seed(b"earlier wallet forms");
    let clock = calendar();
    let mut v = views(&w, clock.entries().last().unwrap().activation_slot);
    let mut seen = std::collections::BTreeSet::new();
    for e in clock.entries().iter().take_while(|e| e.rule_version < 19) {
        // The first transaction after genesis can use slot one.
        v.head.at.slot = e.activation_slot.saturating_sub(1);
        let r = clock.rules_at(v.head.at.slot + 1).unwrap();
        assert_eq!(e.rule_version, r.version);
        let list = draft::ops_json(&v).unwrap();
        for row in list["ops"].as_array().unwrap() {
            let (code, ver) = (number(&row["opType"]), number(&row["opVersion"]));
            if !seen.insert((code, ver)) {
                continue;
            }
            if e.activation_slot > 0 {
                assert!(draft::check_op(clock.rules_at(e.activation_slot - 1).unwrap(), code, ver).is_err());
            }
            if let Some(cases) = row["variant"]["cases"].as_array() {
                for case in cases {
                    check_case(&w, r, row, case, None);
                }
            } else {
                check_case(&w, r, row, row, None);
            }
        }
        assert!(r.ops.iter().all(|pair| seen.contains(pair)));
    }
    // The final list alone misses the old payment proposal.
    assert!(seen.remove(&chain_tx::proposal_actions::RETIRED));
    assert_eq!(seen, versions::definition(18).unwrap().ops.iter().copied().collect());
}

#[test]
fn proposal_create_replaces_the_payment_form_at_rule_15() {
    let w = Wallet::from_seed(b"payment proposal");
    let clock = calendar();
    let slot = clock.entries().iter().find(|e| e.rule_version == 15).unwrap().activation_slot;
    let (before, after) = (views(&w, slot - 1), views(&w, slot));
    let payment = json!({
        "assetId": h32(&clock.rules_at(slot).unwrap().currency_asset),
        "amount": "1", "recipientKind":2,"recipient":h32(&address_word(&[19;20]))
    });
    let old = json!({
        "opType":0x0108, "opVersion":1,"principal":h32(&[17;32]), "signer":h(&w.address()),
        "body":{"account":h32(&[22;32]), "expiresAt":clock.slot_start_ms(slot).unwrap()+86_400_000,
                "opType":0x0901, "action":payment}
    });
    let mut new = old.clone();
    new["opVersion"] = json!(2);
    new["body"]["opVersion"] = json!(1);
    new["body"]["creatorIndices"] = json!([]);
    for (selected, other, request, name) in
        [(&before, &after, old, "ProposalCreate"), (&after, &before, new, "ProposalCreate2Transfer")]
    {
        let r = selected.schedule.rules_at(selected.head.at.slot + 1).unwrap();
        let body = request.as_object().unwrap();
        assert!(draft::build_draft(other, body, None).is_err());
        let made = draft::build_draft(selected, body, None).unwrap();
        assert_eq!(made["typedData"]["primaryType"], name);
        check_review(selected, &made);
        let id = unhex32(made["txId"].as_str().unwrap()).unwrap();
        let signed = json!({"unsigned":made["unsigned"],"signatures":[{"sig":h(&w.sign(&id))}]});
        let wire = draft::signed_bytes_at(signed.as_object().unwrap(), Some(r)).unwrap();
        let a = draft::precheck(selected, &wire).unwrap();
        assert_eq!(a.tx_id, id);
        assert_eq!(check_wallet(&a.tx, r, &wire, &id), made["typedData"]);
        assert!(draft::precheck(other, &wire).is_err());
        let summary = tx_ops::read_indexed(&wire, &id, 0x0108, Some(r)).unwrap().0.unwrap();
        assert_eq!(summary.fields["account"], request["body"]["account"]);
        // Rule 15 also admits a wallet alone for changes of rules.
        // That allowance does not apply to a payment proposal.
        if a.tx.op_version == 2 {
            let mut bare = a.tx.clone();
            bare.header.principal = ZERO32;
            bare.signatures = vec![w.entry(&bare.tx_id().unwrap())];
            let e = draft::precheck(selected, &bare.encode().unwrap()).err().unwrap();
            let expected = chain_tx::codes::Reject::header(chain_tx::codes::PRE_IDENTITY_OP, 2);
            assert_eq!(e.message, draft::reject_error(expected, "").message);
        }
        println!("REPLACEMENT|{}|0108|{}|{name}|{}", r.version, a.tx.op_version, h32(&id));
    }
}

#[test]
fn every_inherited_wallet_type_before_and_after_the_extension() {
    let w = Wallet::from_seed(b"wire compatibility");
    let prior = &versions::definition(19).unwrap().ops;
    assert_eq!(prior.len(), 213);
    let boundary = calendar().entries().last().unwrap().activation_slot;
    for slot in [boundary - 1, boundary] {
        let v = views(&w, slot);
        let r = v.schedule.rules_at(slot).unwrap();
        let list = check_catalogue(&v);
        let voted = crate::api_mode::tests::mixed05::champion_opening(&v, r).0.body;
        assert!(r.ops.starts_with(prior));
        for row in list["ops"].as_array().unwrap().iter().take(prior.len()) {
            let cases = row["variant"]["cases"].as_array();
            if let Some(cases) = cases {
                let code = number(&row["opType"]);
                let ver = number(&row["opVersion"]);
                if chain_tx::proposal_actions::is_variant_form(code, ver) {
                    let mut expected: Vec<_> = chain_tx::proposal_actions::PAIRS.iter().map(|f| f.0).collect();
                    if code == chain_tx::ops::code::PROPOSAL_CREATE {
                        expected.extend(chain_tx::network::listed_pairs(r));
                    }
                    assert_eq!(
                        cases.iter().map(|j| (number(&j["opType"]), number(&j["opVersion"]))).collect::<Vec<_>>(),
                        expected
                    );
                } else {
                    let named = chain_tx::schema::devnet_registry().variant_cases(code, ver).unwrap();
                    assert_eq!(cases.len(), named.len());
                    for (case, (k, p)) in cases.iter().zip(named) {
                        assert_eq!(number(&case["variantCase"]), *k);
                        assert_eq!(case["primaryType"], *p);
                    }
                }
                for case in cases {
                    check_case(&w, r, row, case, Some(&voted));
                }
            } else {
                check_case(&w, r, row, row, Some(&voted));
            }
        }
    }
}

#[test]
fn currency_lock_quotes_follow_the_selected_slot() {
    use chain_tx::{r19_bridge as lock, work};
    let w = Wallet::from_seed(b"wallet currency quote");
    let boundary = calendar().entries().last().unwrap().activation_slot;
    for slot in [boundary - 1, boundary] {
        let v = views(&w, slot);
        let r = v.schedule.rules_at(slot).unwrap();
        let p = Params::lone(r.clone());
        let stored = work::Stored { active_votes: 0, live_pauses: 0 };
        // A missing lock has the currency refund price. A charged success
        // with an existing lock is checked separately by paid_edges.
        for (code, body) in [
            (lock::CLAIM, json!({"lockId":h32(&[5;32]),"preimage":h32(&[9;32])})),
            (lock::REFUND, json!({"lockId":h32(&[5;32])})),
        ] {
            let input = json!({"opType":code,"opVersion":1,"body":body,
                               "signer":h(&w.address()),"principal":h32(&ZERO32)});
            let made = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
            check_review(&v, &made);
            let id = unhex32(made["txId"].as_str().unwrap()).unwrap();
            let reply = json!({"unsigned":made["unsigned"],"signatures":[{"sig":h(&w.sign(&id))}]});
            let wire = draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap();
            let a = draft::precheck(&v, &wire).unwrap();
            assert_eq!(a.tx_id, id);
            let sigs = &a.tx.signatures;
            let basic = work::admission_bound_for(&a.op, true, sigs, r, false, &stored).unwrap();
            let signed = work::admission_bound_for_header(&a.op, sigs, r, false, &stored, &a.tx.header).unwrap();
            let native = chain_exec::tx::lock_bound(&v.head.state, &a, &p, signed).unwrap();
            assert!(native < basic);
            if code == lock::REFUND {
                assert_eq!(native, if slot < boundary { 131_950 } else { 152_600 });
            }
            let expected = if slot < boundary { basic } else { native };
            assert_eq!(a.tx.header.max_work, draft::least_max_work(expected, r.max_tx_work).unwrap());
            println!("LOCK_QUOTE|{}|{code:04X}|{basic}|{native}|{}", r.version, a.tx.header.max_work);
        }
    }
}

#[test]
fn revised_forms_are_drafted_and_reviewed_at_the_selected_slot() {
    let w = Wallet::from_seed(b"revised operation");
    let before = views(&w, calendar().entries()[18].activation_slot - 1);
    let boundary = calendar().entries().last().unwrap().activation_slot;
    for slot in [boundary - 1, boundary] {
        let v = views(&w, slot);
        let r = v.schedule.rules_at(slot).unwrap();
        let list = check_catalogue(&v);
        for (op, version, primary, body) in crate::api_mode::tests::mixed05::named_forms::forms() {
            let row = list["ops"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["opType"] == op && x["opVersion"] == version)
                .unwrap();
            let mut input = json!({"opType":op,"opVersion":version,"body":body,"signer":h(&w.address())});
            if row["principalZero"] == false {
                input["principal"] = json!(h32(&[17; 32]));
            }
            let req = input.as_object().unwrap();
            assert!(draft::build_draft(&before, req, None).is_err(), "early {primary}");
            let made = draft::build_draft(&v, req, None).unwrap_or_else(|e| panic!("{primary} {e:?}"));
            assert_eq!(made["typedData"]["primaryType"], primary);
            assert_eq!(made["typedData"]["message"]["body"], body);
            check_review(&v, &made);
            let id = unhex32(made["txId"].as_str().unwrap()).unwrap();
            let reply = json!({"unsigned":made["unsigned"],"signatures":[{"sig":h(&w.sign(&id))}]});
            let wire = draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap();
            let a = draft::precheck(&v, &wire).unwrap_or_else(|e| panic!("{primary} precheck {e:?}"));
            assert_eq!(a.tx_id, id);
            assert_eq!(check_wallet(&a.tx, r, &wire, &id), made["typedData"]);
            assert!(draft::precheck(&before, &wire).is_err());
            let (summary, signers) =
                tx_ops::read_indexed(&wire, &id, op, Some(r)).unwrap_or_else(|| panic!("index {primary}"));
            let summary = summary.unwrap();
            assert_eq!(signers.len(), 1);
            assert!(tx_ops::read_indexed(&wire, &ZERO32, op, Some(r)).is_none());
            if matches!(op, 0x0b08 | 0x1405 | 0x1411 | 0x1440 | 0x1441) {
                assert!(tx_ops::read_indexed(&wire, &id, op, None).and_then(|x| x.0).is_none());
                assert_eq!(summary.fields.get("detailsOmitted"), Some(&J::Bool(true)));
                for (key, value) in summary.fields.iter().filter(|(k, _)| *k != "detailsOmitted") {
                    assert_eq!(value, &body[key]);
                }
                for key in
                    ["priorR", "priorS", "priorV", "challenge", "metadataCid", "schedule", "equipParents", "entry"]
                {
                    assert!(!summary.fields.contains_key(key));
                }
            }
            println!("REVISED|{}|{op:04X}|{version}|{primary}|{}", r.version, h32(&id));
        }
    }
}

#[test]
fn signed_wallet_examples_keep_their_indexed_fields() {
    let boundary = calendar().entries().last().unwrap().activation_slot;
    let mut before = std::collections::BTreeSet::new();
    for slot in [boundary - 1, boundary] {
        let r = calendar().rules_at(slot).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        let mut examples = 0;
        crate::tests_tx_ops::check_examples(|op, mut header, w, want| {
            let pair = (op.code(), op.version());
            if !r.runs(pair.0, pair.1) || pair.0 == approvals::APPROVAL_PROVE {
                assert!(draft::check_op(r, pair.0, pair.1).is_err());
                return;
            }
            header.rule_version = r.version;
            header.not_before = calendar().slot_start_ms(slot).unwrap();
            header.expires_at = header.not_before + 60_000;
            header.max_work = r.max_tx_work;
            let mut tx = SignedTx {
                network_id: r.network_id,
                header,
                op_type: pair.0,
                op_version: pair.1,
                body: op.to_value(),
                signatures: vec![],
            };
            let id = tx.tx_id().unwrap_or_else(|e| panic!("example {pair:x?} {e:?}"));
            tx.signatures.push(w.entry(&id));
            let bytes = tx.encode().unwrap();
            check_wallet(&tx, r, &bytes, &id);
            let parsed = if chain_tx::schema::POOL_OPS.contains(&pair.0) {
                // Pool history requires a real outcome and omits inputs.
                // A wallet can still inspect the decoded operation.
                let signed = SignedTx::decode_admitted(&bytes, r).unwrap();
                tx_ops::op_of(&signed, &id)
            } else {
                let (entry, signers) =
                    tx_ops::read_indexed(&bytes, &id, pair.0, Some(r)).unwrap_or_else(|| panic!("example {pair:x?}"));
                assert_eq!(signers.len(), 1);
                assert!(tx_ops::read_indexed(&bytes, &ZERO32, pair.0, Some(r)).is_none());
                entry
            };
            let row = parsed.unwrap_or_else(|| panic!("missing {pair:x?}"));
            assert_eq!(serde_json::to_value(row).unwrap(), want(&id), "{pair:x?}");
            seen.insert(pair);
            examples += 1;
            println!("EXAMPLE|{}|{:04X}|{}|{}", r.version, pair.0, pair.1, h32(&id));
        });
        println!("EXAMPLES|{}|{}|{examples}", r.version, seen.len());
        if slot < boundary {
            before = seen;
        } else {
            assert_eq!(seen, before);
        }
    }
}
