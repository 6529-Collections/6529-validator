// Forms with a different schema on this exact operation version. The view
// is synthetic. No signature, listener, or state change is needed here.
pub(super) mod named_forms {
    use super::*;
    use chain_tx::{binding_release, envelope, nft_rights as rights, r19_bridge};

    fn check_review(hub: &Hub, draft: &J) {
        let blank = json!({"unsigned":draft["unsigned"],"signatures":[]});
        let reply = post(hub, "/v1/describe", &blank);
        let result = reply.json();
        assert_eq!(reply.status, 200, "{}: {}", draft["opName"], result["error"]);
        let r = &result["data"];
        for field in ["opType", "opVersion", "opName", "typedData", "txId"] {
            assert!(!draft[field].is_null(), "{field}");
            assert_eq!(r[field], draft[field], "{field}");
        }
        assert_eq!(r["complete"], false);
        assert_eq!(r["ready"], false);
        assert_eq!(r["submit"], json!([]));
    }

    fn with_rules(rules: &Rules) -> Arc<Hub> {
        let mut views = view(0, [9; 32], 1);
        views.schedule = Arc::new((*views.schedule).clone().map_rule_sets(|_| rules.clone()));
        let hub = Hub::local();
        hub.set_views(views);
        hub
    }

    #[test]
    fn unsigned_review_preserves_the_selected_proposal_and_delegate_forms() {
        for version in [19, 20, 21] {
            let hub = with_rules(&crate::tests_tx_ops::joint_fixture(version));
            let id = h32(&[0x5b; 32]);
            let create = json!({"opType":0x108,"opVersion":2,"signer":h(&DIRECT),"body":{
                "account":id,"expiresAt":(MOMENT+60000).to_string(),"opType":0x110f,"opVersion":1,
                "action":{"championId":h32(&[0x41;32])},"creatorIndices":[]}});
            let approve = json!({"opType":0x109,"opVersion":2,"principal":h32(&OWNER),"signer":h(&DIRECT),
                "body":{"proposalId":id,"entries":[]}});
            let execute = json!({"opType":0x10c,"opVersion":2,"principal":h32(&OWNER),"signer":h(&DIRECT),
                "body":{"proposalId":id}});
            let renounce = json!({"opType":0x127,"opVersion":1,"signer":h(&DIRECT),
                "body":{"wallet":h(&[0xac;20])}});
            for (input, primary) in [
                (create, "ProposalCreate2FreezeLift"),
                (approve, "ProposalApprove2"),
                (execute, "ProposalExecute2"),
                (renounce, "WalletDelegateRenounce"),
            ] {
                let reply = post(&hub, "/v1/draft", &input);
                assert_eq!(reply.status, 200, "{primary}: {}", reply.json()["error"]);
                let data = &reply.json()["data"];
                assert_eq!(data["typedData"]["primaryType"], primary);
                check_review(&hub, data);
            }
        }
    }

    #[test]
    fn mixed_review_checks_the_current_network_rule_and_exact_bytes() {
        let old = with_rules(&crate::tests_tx_ops::joint_fixture(19));
        let current = with_rules(&crate::tests_tx_ops::joint_fixture(20));
        let next = with_rules(&crate::tests_tx_ops::joint_fixture(21));
        for five in [false, true] {
            let (req, _) = draft_input(&parts(five, 0, false));
            for (hub, other) in [(&old, &current), (&current, &old), (&current, &next), (&next, &current)] {
                let reply = post(hub, "/v1/draft", &req);
                assert_eq!(reply.status, 200);
                let d = &reply.json()["data"];
                check_review(hub, d);
                let mut blank = json!({"unsigned":d["unsigned"],"signatures":[]});
                assert_eq!(post(other, "/v1/describe", &blank).status, 422);
                blank["unsigned"] = json!(format!("{}00", d["unsigned"].as_str().unwrap()));
                assert_eq!(post(hub, "/v1/describe", &blank).status, 422);
                // The encoder itself refuses mixed requests for another network.
                // Change only the network word after the two schema tags.
                let mut foreign = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
                assert_eq!(&foreign[4..36], &NETWORK_ID_CHAIN_1);
                foreign[4..36].fill(0x44);
                blank["unsigned"] = json!(h(&foreign));
                assert_eq!(post(hub, "/v1/describe", &blank).status, 422);
            }
        }
    }

    #[test]
    fn a_contract_appointment_still_requires_the_approval_setting() {
        for version in [19, 20, 21] {
            let mut rules = crate::tests_tx_ops::joint_fixture(version);
            let request = json!({"opType":0x126,"opVersion":1,"keyType":3,
                "signer":h(&wallet(0xc5)),"nonceLane":15,"feeMode":3,
                "maxFee":"20000000000000000000","maxWork":"3000000","notBefore":T0,"expiresAt":T0+60000,
                "body":{"delegate":h(&wallet(0xc7))}});
            assert_eq!(rules.approvals_contract, [0; 20]);
            let closed = with_rules(&rules);
            assert_eq!(post(&closed, "/v1/draft", &request).status, 400);
            rules.approvals_contract = chain_tx::approvals::APPROVALS_CONTRACT;
            let enabled = with_rules(&rules);
            let reply = post(&enabled, "/v1/draft", &request);
            assert_eq!(reply.status, 200);
            check_review(&enabled, &reply.json()["data"]);
        }
    }

    pub(in crate::api_mode::tests) fn forms() -> Vec<(u16, u16, &'static str, J)> {
        let work = h32(&[0x41; 32]);
        let other = h32(&[0x42; 32]);
        let zero = h32(&ZERO32);
        let wallet = h32(&address_word(&[0xac; 20]));
        let release = json!({"workId":work,"classIndex":1,"step":2,"move":1,"value":"0"});
        let cancel = json!({
            "objectKind":1,"objectId":work,"slot":7,"index":1,"creator":255,"releaseTxId":other
        });
        let refund = json!({
            "lockId":work,"beneficiary":other,"assetId":h32(&[0x48;32]),"phase":1,
            "quantity":"9007199254740993","destination":wallet,"challenge":h32(&[0x56;32]),
            "priorR":zero,"priorS":zero,"priorV":0
        });
        let grant = json!({
            "workId":work,"classIndex":1,"serial":"0","quantity":"1","right":2,"mode":3,
            "use":0,"endMs":"0","mayEnd":1,"granteeKind":2,"grantee":wallet
        });
        let end = json!({
            "workId":work,"classIndex":1,"serial":"0","holder":wallet,
            "entry":{"right":2,"use":0,"mode":3,"mayEnd":1,"grantee":wallet,"fromMs":"1",
                     "endMs":"0","epoch":1,"quantity":"1"}
        });
        let create = json!({"conservationTier":3,"delayDays":0,"bans":[],"metadataCid":"0x","walletPool":1});
        let class = json!({
            "workId":work,"role":7,"variation":1,"supplyRule":1,"cap":"1","startMs":"0","endMs":"0",
            "decisionId":zero,"unitsPerAward":"0","numbering":2,"binding":2,"saleHandler":0,"price":"0",
            "giftRule":1,"giftFee":"0","saleFloor":"0",
            "resale":{"base":0,"rateBps":0,"priceRateBps":0,"minPerSale":"0","maxPerSale":"0","termEndMs":"0"},
            "perMintMax":0,"payAsset":zero,"payLine":zero,"bindingArg":"0","bindingRef":zero,"schedule":[],
            "compose":0,"noGrant":0,"capFee":0,"twin":0,"custodianSet":zero,"custodyTermMs":"0",
            "sealKind":0,"sealedHash":zero,"sealAt":"0","plainHash":zero,"sealNetwork":zero,
            "endowFee":"0","patronBps":0,"patronTo":0,"termsHash":zero,"equipParents":[],"allowedFee":"0","pot":0
        });
        let edit = json!({
            "champion":work,"version":1,"revision":2,"founderEdits":true,"donationSale":zero,
            "dissolutionRule":zero,"destination":zero,"dissolveAt":"0","sealedOpening":zero,
            "fixedTerms":other,"originalText":work,"previousText":work,"nextText":other,"creationCharter":other
        });
        vec![
            (binding_release::OPEN, 1, "BindRelease", release),
            (binding_release::CANCEL, 2, "BindReleaseCancel", cancel),
            (r19_bridge::REFUND, 2, "HashlockRefund2", refund),
            (rights::pool::CREATE, 2, "CollectionCreate2", create),
            (chain_tx::ops::code::CLASS_ADD, 2, "ClassAdd2", class),
            (rights::GRANT, 2, "RightGrant2", grant),
            (rights::END, 2, "RightEnd2", end),
            (chain_tx::champion_lifecycle::CONSTITUTION, 2, "ConstitutionAmend2", edit),
        ]
    }

    #[test]
    fn discovery_and_signed_bond_drafts_use_the_selected_rules() {
        for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let rules = crate::tests_tx_ops::joint_fixture(version);
            let hub = with_rules(&rules);
            let request = json!({"opType":0x1006,"opVersion":1,"signer":h(&DIRECT),"body":{"amount":"1"}});
            let reply = post(&hub, "/v1/draft", &request);
            assert_eq!(reply.status, 200, "{:?}", reply.json());
            let data = &reply.json()["data"];
            assert_eq!(data["typedData"]["primaryType"], "ProviderBondAdd");
            let split = json!({"unsigned":data["unsigned"],"signatures":[{"role":0,"keyType":1,"sig":h(&[0;65])}]});
            let split = split.as_object().unwrap();
            let bytes = draft::signed_bytes_at(split, Some(&rules)).unwrap();
            let tx = SignedTx::decode_admitted(&bytes, &rules).unwrap();
            assert_eq!(tx.header.rule_version, version);
            assert_eq!(h32(&tx.tx_id().unwrap()), data["txId"]);
            assert_eq!(tx.encode().unwrap(), bytes);
            assert_eq!(tx.signatures.len(), 1);
            assert_eq!(tx.signatures[0].sig, [0; 65]);
            assert!(draft::signed_bytes(split).is_err());
            assert!(draft::precheck(&hub.views().unwrap(), &bytes).is_err());
        }
    }

    #[test]
    fn the_eight_operation_forms_return_the_advertised_body_and_identical_unsigned_bytes() {
        for version in [19, 20, 21] {
            let rules = crate::tests_tx_ops::joint_fixture(version);
            let mut views = view(0, [9; 32], 1);
            views.schedule = Arc::new((*views.schedule).clone().map_rule_sets(|_| rules.clone()));
            let rows = draft::ops_json(&views).unwrap();
            let hub = Hub::local();
            hub.set_views(views);
            for (code, ver, primary, body) in forms() {
                let row = rows["ops"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["opType"] == code && r["opVersion"] == ver)
                    .unwrap();
                assert_eq!(row["primaryType"], primary);
                let mut retained = None;
                for op in [json!(code), row["name"].clone()] {
                    let mut req = json!({"opType":op,"opVersion":ver,"signer":h(&DIRECT),"body":body});
                    if row["principalZero"] == false {
                        req["principal"] = json!(h32(&OWNER));
                    }
                    let reply = post(&hub, "/v1/draft", &req);
                    assert_eq!(reply.status, 200, "{primary}: {}", reply.json()["error"]);
                    let d = &reply.json()["data"];
                    assert_eq!(d["typedData"]["primaryType"], primary);
                    assert_eq!(d["typedData"]["message"]["body"], body, "{primary}");
                    check_review(&hub, d);
                    let split = json!({"unsigned":d["unsigned"],"signatures":[]});
                    let bytes = draft::signed_bytes_at(split.as_object().unwrap(), Some(&rules)).unwrap();
                    let tx = SignedTx::decode_admitted(&bytes, &rules).unwrap();
                    assert_eq!((tx.op_type, tx.op_version), (code, ver));
                    assert_eq!(tx.header.rule_version, version);
                    assert_eq!(h32(&tx.tx_id().unwrap()), d["txId"]);
                    assert_eq!(tx.encode().unwrap(), bytes);
                    if let Some(old) = retained.replace(bytes.clone()) {
                        assert_eq!(old, bytes);
                    }
                    assert!(draft::precheck(&hub.views().unwrap(), &bytes).is_err());
                    let mut other = tx;
                    other.network_id = [0x44; 32];
                    assert!(crate::send::typed_data(&other).is_none());
                    other.network_id = NETWORK_ID_CHAIN_1;
                    other.header.rule_version = 18;
                    assert!(crate::send::typed_data(&other).is_none());

                    // Keep the shape and change one field. Only the constitution
                    // case uses a type mismatch since its values depend on state.
                    let (field, value) = match code {
                        binding_release::OPEN => ("classIndex", json!(0)),
                        binding_release::CANCEL => ("objectId", json!(h32(&ZERO32))),
                        r19_bridge::REFUND => ("phase", json!(0)),
                        rights::pool::CREATE => ("walletPool", json!(0)),
                        chain_tx::ops::code::CLASS_ADD => ("workId", json!(h32(&ZERO32))),
                        rights::GRANT => ("quantity", json!("0")),
                        rights::END => ("holder", json!(h32(&ZERO32))),
                        chain_tx::champion_lifecycle::CONSTITUTION => ("founderEdits", json!("wrong type")),
                        _ => unreachable!(),
                    };
                    req["body"][field] = value;
                    let refused = post(&hub, "/v1/draft", &req);
                    let status = if field == "founderEdits" { 400 } else { 422 };
                    assert_eq!(refused.status, status, "{primary} {}", refused.json());
                    assert!(refused.json()["data"].is_null());
                }
            }
        }
    }

    #[test]
    fn form_selection_keeps_earlier_operations_on_their_own_table() {
        for (code, ver, _, _) in forms() {
            let earlier = envelope::wallet_form_registry(&NETWORK_ID_CHAIN_1, 18, code, ver);
            assert!(earlier.is_err());
            assert!(envelope::wallet_form_registry(&[0x44; 32], 19, code, ver).is_err());
            if ver == 2 {
                assert!(envelope::wallet_form_registry(&NETWORK_ID_CHAIN_1, 19, code, 1).unwrap().is_none());
            }
        }
    }
}
