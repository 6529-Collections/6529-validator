// Include after mixed05.rs in isolated tests only. A size-only wallet
// descriptor exercises structural decoding. No signing, recovery, verified
// authority, live hub or public simulation interface is part of this fixture.
#[cfg(test)]
mod same_head05 {
    use super::*;
    use chain_exec::fees::{self, BlockFees, FeeStep};
    use chain_exec::params::{Block, Env, Params};
    use chain_exec::tx::{execute_charged, TxOutcome};
    use chain_tx::envelope::{admit, check_window, Admitted};
    use chain_tx::header::{encode_signatures, SigEntry, ROLE_SIGNER};
    use chain_tx::ops::Op;

    const DAY: u32 = 20_833;

    fn prepare(hub: &Arc<Hub>, root: B32, mult: u128, missing: bool) {
        let mut v = view(0, root, mult);
        let mut lists = HeldLists::new();
        let leaf = TdhLeaf { wallet: DIRECT, cid: [0xc1; 32], identity_tdh: 1_000, wallet_tdh: 1_000, wallet_count: 1 };
        let (wallet_root, changes_root) = lists.insert(DAY, vec![leaf], vec![]).unwrap();
        let roots = lists.roots(DAY).unwrap();
        typed::put(
            &mut v.head.state,
            &keys::tdh_day(DAY),
            &TdhDay {
                wallet_root,
                wallet_count: 1,
                changes_root,
                pairs_root: roots.pairs_root,
                actors_root: roots.actors_root,
                ..TdhDay::default()
            },
        )
        .unwrap();
        typed::put(&mut v.head.state, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        hub.set_views(v);
        if !missing {
            hub.add_tdh(TdhHeld::of(&lists, DAY).unwrap());
        }
    }

    fn current(hub: &Hub, selected: &Arc<Views>) -> bool {
        hub.views().is_some_and(|live| Arc::ptr_eq(&live, selected))
    }

    // All labels and ordered actions come from request. Require full projection
    // equality including unsigned transaction, time, cap, tip, signer and payer.
    fn bind(hub: &Hub, selected: &Arc<Views>, request: &J, row: &J) -> Option<Admitted> {
        if !current(hub, selected) || !same_context(selected, row) {
            return None;
        }
        let d = &row["data"];
        let own = super::super::super::draft::build_draft(selected, request.as_object()?, None).ok()?;
        if &own != d || d["feePayer"] != json!({"kind":"identity","account":h32(&OWNER)}) {
            return None;
        }
        let hex = d["unsigned"].as_str()?.strip_prefix("0x")?;
        if !hex.is_ascii() || hex.len() % 2 != 0 {
            return None;
        }
        let mut bytes: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect::<Option<_>>()?;
        let slot = selected.head.at.slot.checked_add(1)?;
        let r = selected.schedule.rules_at(slot)?;
        if bytes.len().checked_add(79)? > r.max_tx_bytes {
            return None;
        }
        encode_signatures(&[SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }], &mut bytes);
        let a = admit(&bytes, r).ok()?;
        check_window(&a.tx.header, selected.schedule.slot_start_ms(slot)?).ok()?;
        if d["txId"] != h32(&a.tx_id) || d["fee"]["sizeBytes"] != a.size {
            return None;
        }
        Some(a)
    }

    fn observe(s: &State, o: &Op) -> J {
        match o {
            Op::RatingSet(r) => {
                let key = keys::rating(&OWNER, r.matter, r.target_kind, &r.target, &r.category);
                let entry = typed::get::<Rating, _>(s, &key).unwrap();
                json!({"value":entry.value.to_string(),"version":entry.updated_height.to_string()})
            }
            Op::VoteSet(v) => {
                let key = keys::vote(&OWNER, &v.decision_id, &v.entry_id);
                let entry = typed::get::<Vote, _>(s, &key).unwrap();
                let budget = typed::get::<VoterBudget, _>(s, &keys::voter_budget(&OWNER, &v.decision_id)).unwrap();
                let decision = typed::get::<Decision, _>(s, &keys::decision(&v.decision_id)).unwrap();
                json!({"value":entry.value.to_string(),"version":entry.updated_height.to_string(),
                    "configVersion":decision.config_version,"kind":decision.config.kind,"status":decision.status,
                    "scope":decision.config.credit_scope,"activeVotes":budget.active_votes,
                    "spent":budget.spent.to_string()})
            }
            _ => panic!("outside the four/five deterministic actions"),
        }
    }

    fn preview(hub: &Hub, selected: &Arc<Views>, req: &J, row: &J) -> Option<J> {
        let a = bind(hub, selected, req, row)?;
        let d = &row["data"];
        let info = &d["mixed"];
        let Op::MixedRequest(batch) = &a.op else { return None };
        let s = &selected.head.state;
        let roots = s.roots();
        let t = chain_exec::tdh::current_day(s).ok()??;
        let held = hub.tdh(t.day, &t.wallet_root)?;
        if held.roots != t {
            return None;
        }
        let slot = selected.head.at.slot.checked_add(1)?;
        let height = selected.head.at.height.checked_add(1)?;
        let block = Block { height, time_ms: selected.schedule.slot_start_ms(slot)? };
        let rules = selected.schedule.rules_at(slot)?;
        let p = Params::new(rules.clone());
        let market = chain_node::read::fee_rules_of(rules)?;
        let prices = BlockFees {
            fee_rules: &market,
            base_fees: fees::base_fees_of(s, &market).ok()?,
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let fee = FeeStep::new(&prices, false, rules);
        let ord = chain_exec::EntryOrdinal::new();
        ord.reset(1);
        let env = Env { block, params: &p, tdh: held.lists.as_ref(), entry_ordinal: &ord };
        let result = execute_charged(s, &env, &a, &[], &fee).ok()?;
        let TxOutcome::Executed(done) = result else { return None };
        if !current(hub, selected) || fee.wallet().is_some() {
            return None;
        }
        let charge = done.fee?;
        let mut fork = s.fork();
        fork.apply(&done.diff).ok()?;
        let h = &a.tx.header;
        let nonce = |v: &State| chain_exec::nonce::expected(v, &OWNER, &h.key_id, h.nonce_lane).unwrap();
        let balance =
            |v: &State| chain_exec::money::balance(v, HolderKind::Principal, &OWNER, &rules.currency_asset).unwrap();
        assert_eq!(nonce(s), h.nonce);
        assert_eq!(nonce(&fork), h.nonce + 1);
        assert_eq!(balance(s) - balance(&fork), charge.charge);
        let reserve = info["reserve"].as_str()?.parse::<u128>().ok()?;
        assert_eq!(charge.charge + charge.refund, reserve);
        let work = u128::from(done.ru_used);
        let amount = |key: &str| info[key].as_str().unwrap().parse::<u128>().unwrap();
        let base = amount("basePerByte") * (a.size as u128) + amount("basePerWork") * work;
        let tip = work * h.tip_per_ru.min((h.max_fee - base) / work);
        assert_eq!((charge.base, charge.tip, charge.charge), (base, tip, base + tip));
        let failed = done.code != 0;
        assert_eq!(ord.mark(), if failed { 1 } else { 3 });
        let mut items = vec![];
        for (index, op) in batch.entries.iter().enumerate() {
            let prior = observe(s, op);
            let after = observe(&fork, op);
            assert_eq!(prior == after, failed);
            if !failed {
                let wanted = match op {
                    Op::RatingSet(r) => r.value,
                    Op::VoteSet(v) => v.amount,
                    _ => unreachable!(),
                };
                assert_eq!(after["value"], wanted.to_string());
                assert_eq!(after["version"], height.to_string());
            }
            items.push(json!({"index":index,"opType":op.code(),"beforeAtParent":prior,
                "afterOnFork":after,"appliedOnFork":!failed}));
        }
        assert_eq!(roots, s.roots());
        if !current(hub, selected) {
            return None;
        }
        let child = done.detail & 0xffff;
        Some(json!({
            "fixture":true,"canSubmit":false,"signatureVerified":false,
            "txId":d["txId"],"request":d["typedData"]["message"]["body"],
            "selected":info,"read":row["read"],"network":d["envelope"]["networkId"],
            "header":d["envelope"]["header"],"signerDescriptors":d["signatures"],"payer":d["feePayer"],
            "estimate":d["fee"],"evaluation":{"height":height,"slot":slot,"time":block.time_ms},
            "trial":{"code":done.code,"detail":done.detail,"failedIndex":child.checked_sub(1),
                "ordinalBefore":1,"ordinalAfter":ord.mark(),"items":items,
                "chargedWork":done.ru_used.to_string(),"envelopeBytes":done.envelope_bytes,
                "handlerBytes":done.handler_bytes,"base":base.to_string(),"tip":tip.to_string(),
                "charge":charge.charge.to_string(),"refund":charge.refund.to_string(),
                "nonceAfter":nonce(&fork).to_string()}
        }))
    }

    #[test]
    fn mixed05_initial_imports_must_be_complete() {
        let hub = Hub::local();
        let children = parts(false, 0, false);
        let (mixed, _) = draft_input(&children);
        let (rating, _) = draft_input(&children[..2]);
        let mut before = view(0, [0x61; 32], 1);
        typed::put(
            &mut before.head.state,
            &keys::identity_import(),
            &IdentityImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 },
        )
        .unwrap();
        hub.set_views(before);
        if !EXPECT_MIXED {
            assert_eq!(refused(&hub, &mixed), 422);
            return;
        }
        assert!(refused(&hub, &mixed) < 500);
        assert!(refused(&hub, &rating) < 500);
        let mut waiting = view(0, [0x62; 32], 1);
        typed::put(
            &mut waiting.head.state,
            &keys::waves_import(),
            &typed::WavesImport { file_hash: [2; 32], count: 3, next: 2, start_ms: 0, done_height: 0 },
        )
        .unwrap();
        hub.set_views(waiting);
        assert!(refused(&hub, &mixed) < 500);
        assert_eq!(post(&hub, "/v1/draft", &rating).status, 200);
        hub.set_views(view(0, [0x63; 32], 1));
        assert_eq!(post(&hub, "/v1/draft", &mixed).status, 200);
    }

    #[test]
    fn mixed05_exact_same_head_charge_and_rollback() {
        let hub = Hub::local();
        prepare(&hub, [0x71; 32], 1, false);
        let active = hub.views().unwrap();
        let roots = active.head.state.roots();
        let (plain, _) = draft_input(&parts(false, 0, false));
        if !EXPECT_MIXED {
            assert_eq!(refused(&hub, &plain), 422);
            return;
        }
        for (label, five, stale, tip) in [
            ("FOUR", false, false, false),
            ("FIVE", true, false, false),
            ("STALE", false, true, false),
            ("TIP", false, false, true),
        ] {
            let (mut request, ce) = draft_input(&parts(five, if stale { 5 } else { 0 }, false));
            if tip {
                request["tipPerRu"] = json!("100000000000");
                request["maxFee"] = json!("40819200000000000");
            }
            let (required, limit) = estimate(0, five);
            let row = quoted(&hub, &request, &ce, required, limit, 1);
            let report = preview(&hub, &active, &request, &row).expect("same-head trial");
            let result = &report["trial"];
            let (code, detail) = if stale { (0x1001, 0x00050004) } else { (0, 0) };
            assert_eq!(result["code"], code);
            assert_eq!(result["detail"], detail);
            assert_eq!(result["failedIndex"], if stale { json!(3) } else { J::Null });
            if !five {
                assert_eq!(result["chargedWork"], if stale { "467700" } else { "675400" });
                assert_eq!(result["handlerBytes"], if stale { 0 } else { 4006 });
            }
            assert_eq!(active.head.state.roots(), roots);
            assert_eq!(report, preview(&hub, &active, &request, &row).unwrap());
            if tip {
                let raw = result["tip"].as_str().unwrap().parse::<u128>().unwrap();
                assert!(raw > 0 && raw < 675_400 * 100_000_000_000u128);
                assert!(result["refund"].as_str().unwrap().parse::<u128>().unwrap() < 675_400);
            }
            println!("TRIAL09_{label} {report}");
        }
    }

    #[test]
    fn mixed05_refuse_drift_before_execution() {
        let hub = Hub::local();
        prepare(&hub, [0x72; 32], 1, false);
        let active = hub.views().unwrap();
        let (req, ce) = draft_input(&parts(false, 0, false));
        if !EXPECT_MIXED {
            assert_eq!(refused(&hub, &req), 422);
            return;
        }
        let row = quoted(&hub, &req, &ce, BASE4, CLIENT4, 1);
        for path in [
            "/read/root",
            "/data/readAt",
            "/data/mixed/registrationRoot",
            "/data/mixed/basePerByte",
            "/data/mixed/basePerWork",
            "/data/mixed/requiredWork",
            "/data/mixed/reserve",
            "/data/unsigned",
            "/data/txId",
            "/data/envelope/header/nonce",
            "/data/fee/maxFee",
            "/data/signatures/0/signer",
            "/data/feePayer/account",
            "/data/typedData/message/body/entries/3/body",
        ] {
            let mut changed = row.clone();
            *changed.pointer_mut(path).unwrap() = J::Null;
            assert!(bind(&hub, &active, &req, &changed).is_none(), "{path}");
        }
        let mut reordered = req.clone();
        reordered["body"]["entries"].as_array_mut().unwrap().swap(0, 1);
        assert!(bind(&hub, &active, &reordered, &row).is_none());
        let mut nonce = req.clone();
        nonce["nonce"] = json!("1");
        assert!(bind(&hub, &active, &nonce, &row).is_none());
        prepare(&hub, [0x73; 32], 2, false);
        assert!(preview(&hub, &active, &req, &row).is_none());
        let next = hub.views().unwrap();
        assert!(preview(&hub, &next, &req, &row).is_none());
        let repriced = quoted(&hub, &req, &ce, BASE4, CLIENT4, 2);
        let report = preview(&hub, &next, &req, &repriced).unwrap();
        assert_eq!(report["trial"]["charge"], "23664000000000000");
        println!("TRIAL09_RATE {report}");
        let absent = Hub::local();
        prepare(&absent, [0x72; 32], 1, true);
        let missing = absent.views().unwrap();
        assert!(bind(&absent, &missing, &req, &row).is_some());
        assert!(preview(&absent, &missing, &req, &row).is_none());
    }
}
