// Detached test fixture only. No key material, route or live transaction.
// One mixed envelope versus individually framed scalar siblings. The direct
// requests are priced in order on a private overlay, not on a produced chain.
#[cfg(test)]
mod approve05 {
    use super::*;
    use chain_exec::decisions::{polls::poll_status, APPROVE, SCOPE_ENTRY};
    use chain_exec::fees::{self, BlockFees, FeeStep};
    use chain_exec::params::{Block, Env, Params};
    use chain_exec::tx::{execute_charged, stored_for_admission, TxOutcome};
    use chain_exec::typed::{GroupDef, Poll, PollBallot, ResultRecord, Wave};
    use chain_tx::codes;
    use chain_tx::envelope::{admit, check_window};
    use chain_tx::header::{encode_signatures, SigEntry, ROLE_SIGNER};
    use chain_tx::wave_ops::{group, wave, Clause, GroupRef};
    use chain_tx::work::{admission_bound_for_header, mixed_admission_bound_for};

    const TODAY: u32 = 20_833;
    const POLL: B32 = [0x61; 32];
    const WAVE: B32 = [0x51; 32];
    const CID: B32 = [0xc1; 32];
    const A: B32 = [0xe1; 32];
    const B: B32 = [0xe2; 32];
    const TARGET: B32 = [0xb1; 32];
    const REP: u16 = 0x0701;
    const VOTE: u16 = 0x0606;
    const BALLOT: u16 = 0x0608;

    // Same direct wallet on both days. The poll uses yesterday's amount,
    // not the larger current amount, even where today's vote is allowed.
    fn world(scope: u8, poll_power: u64, group_floor: i64) -> (State, HeldLists) {
        let mut s = view(0, [9; 32], 1).head.state;
        let mut lists = HeldLists::new();
        for (day, power) in [(TODAY - 1, poll_power), (TODAY, 1000)] {
            let leaf = TdhLeaf { wallet: DIRECT, cid: CID, identity_tdh: power, wallet_tdh: power, wallet_count: 1 };
            lists.insert(day, vec![leaf], vec![]).unwrap();
            let roots = lists.roots(day).unwrap();
            let record = TdhDay {
                wallet_root: roots.wallet_root,
                wallet_count: 1,
                changes_root: roots.changes_root,
                pairs_root: roots.pairs_root,
                actors_root: roots.actors_root,
                ..Default::default()
            };
            typed::put(&mut s, &keys::tdh_day(day), &record).unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: TODAY }).unwrap();
        typed::put(
            &mut s,
            &keys::wave(&WAVE),
            &Wave { version: 1, status: wave::OPEN, wave_type: 1, controller: TARGET, ..Wave::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::poll(&POLL),
            &Poll {
                wave_id: WAVE,
                options_hash: [9; 32],
                option_count: 32,
                max_choices: 2,
                close_time: MOMENT + 60_000,
                snapshot_day: TODAY - 1,
                wallet_root: lists.roots(TODAY - 1).unwrap().wallet_root,
                min_tdh: 150,
                only_posters: false,
                status: poll_status::OPEN,
                ballots: 0,
                tallies: vec![0; 32],
                origin: NATIVE,
            },
        )
        .unwrap();
        let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D_ID)).unwrap();
        d.config.kind = APPROVE;
        d.config.threshold = 2;
        d.config.max_winners = 1;
        d.config.first_result = 0;
        d.config.rolling = false;
        d.config.gaps.clear();
        d.config.credit_scope = scope;
        d.next_result_time = 0;
        let id = [0x9c; 32];
        let rule = GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            clauses: vec![Clause {
                metric: group::REP,
                category: chain_tx::ids::category_id("Art"),
                rater: ZERO32,
                min: group_floor,
                max: 1000,
            }],
            ..GroupDef::default()
        };
        typed::put(&mut s, &keys::group_def(&id, 1), &rule).unwrap();
        d.vote_group = GroupRef { group_id: id, version: 1 };
        typed::put(&mut s, &keys::decision(&D_ID), &d).unwrap();
        (s, lists)
    }

    #[derive(Clone)]
    struct Child {
        code: u16,
        ce: Vec<u8>,
        body: J,
    }
    fn rating_child() -> Child {
        let art = chain_tx::ids::category_id("Art");
        Child {
            code: REP,
            ce: parts(false, 0, false)[0].1.clone(),
            body: json!({
                "matter":1,"targetKind":1,"target":h32(&TARGET),"category":h32(&art),
                "categoryName":"Art","value":1,"priorVersion":0
            }),
        }
    }
    fn poll_child() -> Child {
        let mut ce = POLL.to_vec();
        ce.extend(0x8000_0001u32.to_be_bytes());
        ce.extend(0u32.to_be_bytes());
        ce.extend(DIRECT);
        Child {
            code: BALLOT,
            ce,
            body: json!({
                "pollId":h32(&POLL),"selection":0x8000_0001u32,"priorVersion":0,"wallet":h(&DIRECT)
            }),
        }
    }
    fn vote_child(id: B32, amount: i64, prior: u64, scope: u8) -> Child {
        let mut ce = D_ID.to_vec();
        ce.extend(1u32.to_be_bytes());
        ce.extend(id);
        ce.extend(amount.to_be_bytes());
        ce.extend(prior.to_be_bytes());
        ce.push(scope);
        Child {
            code: VOTE,
            ce,
            body: json!({
                "decisionId":h32(&D_ID),"expectedConfigVersion":1,"entryId":h32(&id),
                "amount":amount.to_string(),"priorVoteVersion":prior.to_string(),"budgetScope":scope
            }),
        }
    }

    // Identity/REP, poll, ballot, budget, individual votes, entries,
    // decision, and the frozen result are compared on both paths.
    fn snapshot(s: &State, time: u64) -> J {
        let k = keys::rating(&OWNER, 1, 1, &TARGET, &chain_tx::ids::category_id("Art"));
        let r = typed::get::<Rating, _>(s, &k).unwrap();
        let d = typed::get::<Decision, _>(s, &keys::decision(&D_ID)).unwrap();
        let budget = typed::get::<VoterBudget, _>(s, &keys::voter_budget(&OWNER, &D_ID)).unwrap();
        let poll = typed::get::<Poll, _>(s, &keys::poll(&POLL)).unwrap();
        let ballot = typed::get::<PollBallot, _>(s, &keys::poll_ballot(&POLL, &CID)).unwrap();
        let voter = |id| {
            let e = typed::get::<DecisionItem, _>(s, &keys::entry(&id)).unwrap();
            let v = typed::get::<Vote, _>(s, &keys::vote(&OWNER, &D_ID, &id)).unwrap();
            json!({"value":v.value,"prior":v.updated_height,"status":e.status,
                "total":e.total.to_string(),"rank":e.rank,"resultTime":e.result_time})
        };
        let result = typed::get::<ResultRecord, _>(s, &keys::result(&D_ID, time)).unwrap();
        let winner = result.winners.first().map(|w| {
            json!({"entry":h32(&w.entry_id),"score":w.score.to_string(),
            "rank":w.rank,"tieOrdinal":w.last_increase_index})
        });
        json!({"rep":r.value,"repVersion":r.updated_height,"status":d.status,"winner":winner,
            "results":d.next_occurrence,"activeEntries":d.active_entries,"lastResultTime":d.next_result_time,
            "activeVotes":budget.active_votes,"spent":budget.spent,"a":voter(A),"b":voter(B),
            "ballots":poll.ballots,"tallies":poll.tallies,"selection":ballot.selection,"ballotVersion":ballot.version})
    }

    fn request(actions: &[Child], combined: bool) -> (J, Vec<u8>) {
        if combined {
            let rows = actions.iter().map(|c| (c.code, c.ce.clone())).collect::<Vec<_>>();
            draft_input(&rows)
        } else {
            let [c] = actions else { unreachable!() };
            (
                json!({"opType":c.code,"opVersion":1,"principal":h32(&OWNER),
                "signer":h(&DIRECT),"body":c.body}),
                c.ce.clone(),
            )
        }
    }

    // These prices are an independent oracle for the pinned 184 fixture.
    // No discount is assigned for reusing a complete sweep.
    fn accounting(s: &State, actions: &[Child]) -> (u64, u64) {
        let mut n = typed::get::<VoterBudget, _>(s, &keys::voter_budget(&OWNER, &D_ID)).unwrap().active_votes;
        let mut floor = 101_800;
        let mut extra = 0;
        for c in actions {
            floor += match c.code {
                REP => 144_700,
                BALLOT => 507_200,
                VOTE => {
                    let zero = c.body["amount"] == "0";
                    let variable = if zero { 0 } else { u64::from(n) * TURN };
                    if !zero {
                        extra += 8 * TURN;
                        n += 1;
                    }
                    573_700 + variable
                }
                _ => unreachable!(),
            };
            extra += 150_000;
        }
        (floor, floor + extra)
    }

    fn run(
        state: &mut State,
        lists: &HeldLists,
        ord: &chain_exec::EntryOrdinal,
        height: u64,
        actions: &[Child],
        combined: bool,
    ) -> J {
        let hub = Hub::local();
        let (req, ce) = request(actions, combined);
        let mut v = view(0, [height as u8; 32], 1);
        v.head.at.height = height - 1;
        v.head.at.slot = height - 1;
        v.head.at.time_ms = v.schedule.slot_start_ms(height - 1).unwrap();
        v.made_ms = v.head.at.time_ms;
        v.finalized.at.height = height - 2;
        v.finalized.at.slot = height - 2;
        v.finalized.at.time_ms = v.schedule.slot_start_ms(height - 2).unwrap();
        v.head.state = state.fork();
        hub.set_views(v);
        for day in [TODAY - 1, TODAY] {
            hub.add_tdh(TdhHeld::of(lists, day).unwrap());
        }
        let view = hub.views().unwrap();
        let r = view.schedule.rules_at(height).unwrap();
        let block = Block { height, time_ms: view.schedule.slot_start_ms(height).unwrap() };
        let roots = state.roots();
        let reply = post(&hub, "/v1/draft", &req);
        let row = reply.json();
        assert_eq!(reply.status, 200, "draft refused {:?}", row.get("error"));
        let d = &row["data"];
        let hex = d["unsigned"].as_str().unwrap().strip_prefix("0x").unwrap();
        let mut bytes: Vec<u8> =
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(bytes[181..], ce);
        // Structural size only as in the existing 170 rehearsal.
        // A real verifier would not accept this empty wallet descriptor.
        encode_signatures(&[SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }], &mut bytes);
        let a = admit(&bytes, r).unwrap();
        let h = &a.tx.header;
        check_window(h, block.time_ms).unwrap();
        assert_eq!(a.size, 260 + ce.len());
        assert_eq!(a.tx.op_type, if combined { MIXED_REQUEST } else { actions[0].code });
        assert_eq!(d["txId"], h32(&a.tx_id));
        assert_eq!(d["fee"]["sizeBytes"], a.size);
        assert_eq!(d["readAt"], height - 1);
        assert_eq!(d["feePayer"], json!({"kind":"identity","account":h32(&OWNER)}));
        assert_eq!((h.principal, h.key_id, h.auth_ref, h.sponsor_ref), (OWNER, address_word(&DIRECT), ZERO32, ZERO32));
        assert_eq!((h.key_type, h.fee_mode, h.nonce_lane, h.tip_per_ru), (1, 3, 0, 0));
        let nonce = |s: &State| chain_exec::nonce::expected(s, &OWNER, &h.key_id, 0).unwrap();
        let balance =
            |s: &State| chain_exec::money::balance(s, HolderKind::Principal, &OWNER, &r.currency_asset).unwrap();
        assert_eq!(h.nonce, nonce(state));
        let opening = balance(state);
        let (floor, limit) = accounting(state, actions);
        let computed = if combined {
            assert!(same_context(&view, &row));
            assert_eq!(d["mixed"]["requiredWork"], floor.to_string());
            mixed_admission_bound_for(&a.op, false, &a.tx.signatures, r, false, |op| {
                stored_for_admission(state, op, &OWNER).ok()
            })
            .unwrap()
        } else {
            let stored = stored_for_admission(state, &a.op, &OWNER).unwrap();
            admission_bound_for_header(&a.op, &a.tx.signatures, r, false, &stored, h).unwrap()
        };
        assert_eq!((computed, h.max_work), (floor, limit));
        let reserve = (a.size as u128) * RATE_BYTE + u128::from(limit) * RATE_WORK;
        assert_eq!(d["fee"]["worst"], reserve.to_string());
        if combined {
            assert_eq!(d["mixed"]["reserve"], reserve.to_string());
        }
        assert_eq!(h.max_fee, reserve * 9 / 4);
        let p = Params::new(r.clone());
        assert!(r.vote_take_back);
        if actions.iter().any(|c| c.code == VOTE) {
            let decision = typed::get::<Decision, _>(state, &keys::decision(&D_ID)).unwrap();
            chain_tx::decision_ops::check_config(&decision.config, 6, h, r).unwrap();
        }
        let market = chain_node::read::fee_rules_of(r).unwrap();
        let prices = BlockFees {
            fee_rules: &market,
            base_fees: fees::base_fees_of(state, &market).unwrap(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&prices, false, r);
        let env = Env { block, params: &p, tdh: lists, entry_ordinal: ord };
        let start = ord.mark();
        let TxOutcome::Executed(done) = execute_charged(state, &env, &a, &[], &step).unwrap() else {
            panic!("step 9 denied")
        };
        assert_eq!(roots, state.roots());
        assert!(step.wallet().is_none());
        let fee = done.fee.unwrap();
        assert_eq!(reserve, fee.charge + fee.refund);
        assert_eq!(fee.charge, (a.size as u128) * RATE_BYTE + u128::from(done.ru_used) * RATE_WORK);
        if done.code != 0 {
            assert_eq!((done.handler_bytes, ord.mark()), (0, start));
        }
        state.apply(&done.diff).unwrap();
        assert_eq!(nonce(state), h.nonce + 1);
        assert_eq!(balance(state) + fee.charge, opening);
        assert_eq!(view.head.state.roots(), roots);
        json!({"bytes":a.size,"floor":floor,"maxWork":limit,"nonce":h.nonce,"nonceAfter":nonce(state),
            "work":done.ru_used,"opWork":done.op_work,"handlerBytes":done.handler_bytes,"envelopeBytes":done.envelope_bytes,
            "reserve":reserve.to_string(),"maxFee":h.max_fee.to_string(),"charged":fee.charge.to_string(),
            "refund":fee.refund.to_string(),"code":done.code,"detail":done.detail,
            "ordinalBefore":start,"ordinalAfter":ord.mark()})
    }

    fn compare(
        tag: &str,
        world: &State,
        lists: &HeldLists,
        actions: &[Child],
        result_time: u64,
        failure: Option<(u16, u32)>,
    ) -> J {
        let id = world.roots();
        let initial = snapshot(world, result_time);
        let mut batch = world.fork();
        let mut serial = world.fork();
        let combined_ord = chain_exec::EntryOrdinal::new();
        let scalar_ord = chain_exec::EntryOrdinal::new();
        combined_ord.reset(1);
        scalar_ord.reset(1);
        let mixed = run(&mut batch, lists, &combined_ord, 10, actions, true);
        let mut direct = Vec::new();
        for (i, child) in actions.iter().enumerate() {
            let scalar = run(&mut serial, lists, &scalar_ord, 10, std::slice::from_ref(child), false);
            let last = i + 1 == actions.len();
            if !last {
                assert_eq!(scalar["code"], 0);
            }
            direct.push(scalar);
        }
        let last = direct.last().unwrap();
        let start = mixed["nonce"].as_u64().unwrap();
        let total = |k: &str| direct.iter().map(|v| v[k].as_u64().unwrap()).sum::<u64>();
        assert_eq!(mixed["nonceAfter"], start + 1);
        assert_eq!(last["nonceAfter"], start + actions.len() as u64);
        let after = snapshot(&batch, result_time);
        let separate = snapshot(&serial, result_time);
        let (code, field) = failure.unwrap_or((0, 0));
        assert_eq!(mixed["code"], code);
        assert_eq!(last["code"], code);
        assert_eq!(last["detail"], field << 16);
        match failure {
            None => {
                assert_eq!(mixed["detail"], 0);
                assert_eq!(after, separate);
                assert_eq!(mixed["ordinalAfter"], last["ordinalAfter"]);
                assert_eq!(mixed["opWork"], total("opWork"));
                assert_eq!(mixed["handlerBytes"], total("handlerBytes"));
                let saved = 90_000 * ((actions.len() - 1) as u64);
                assert_eq!(total("work"), mixed["work"].as_u64().unwrap() + saved);
            }
            Some(_) => {
                assert_eq!(mixed["detail"], (field << 16) | actions.len() as u32);
                assert_eq!(after, initial);
                assert_ne!(after, separate);
                assert_eq!(mixed["ordinalAfter"], 1);
            }
        }
        assert_eq!(id, world.roots());
        let ordered = actions.iter().map(|c| json!({"opType":c.code,"opVersion":1,"body":c.body})).collect::<Vec<_>>();
        let record = json!({"fixture":true,"signatureVerified":false,"canSubmit":false,
            "actions":ordered,"mixed":mixed,"scalar":direct,
            "prior":initial,"mixedAfter":after,"scalarAfter":separate});
        println!("COMPARE05_{tag} {record}");
        record
    }

    #[test]
    fn approve05_price_and_threshold() {
        if !EXPECT_MIXED {
            assert!(!rules19().accepts_op(MIXED_REQUEST, VERSION));
            return;
        }
        for (tag, scope, value) in [
            ("EXACT", SCOPE_DECISION, 2),
            ("LOW", SCOPE_DECISION, 1),
            ("ENTRY", SCOPE_ENTRY, 2),
            ("ABOVE", SCOPE_DECISION, 3),
        ] {
            let (s, lists) = world(scope, 150, 0);
            let actions = [rating_child(), poll_child(), vote_child(A, value, 0, scope)];
            let record = compare(tag, &s, &lists, &actions, MOMENT, None);
            assert_eq!(record["mixed"]["bytes"], 522);
            assert_eq!(record["mixed"]["floor"], 1_327_400);
            assert_eq!(record["mixed"]["maxWork"], 1_941_400);
            let after = &record["mixedAfter"];
            assert_eq!(after["rep"], 1);
            assert_eq!(after["ballots"], 1);
            assert_eq!(after["selection"], 0x8000_0001u32);
            assert_eq!(after["tallies"][0], 1);
            assert_eq!(after["tallies"][31], 1);
            assert_eq!(after["a"]["value"], value);
            if value >= 2 {
                assert_eq!(after["status"], status::ENDED);
                assert_eq!(after["a"]["status"], entry_status::WINNER);
                assert_eq!(after["results"], 1);
                assert_eq!(after["winner"]["entry"], h32(&A));
                assert_eq!(after["winner"]["score"], value.to_string());
            } else {
                assert_eq!(after["status"], status::PUBLISHED);
                assert_eq!(after["a"]["status"], entry_status::ACTIVE);
                assert_eq!(after["results"], 0);
                assert_eq!(after["winner"], J::Null);
            }
        }
    }

    #[test]
    fn approve05_paid_last_rejection_is_atomic() {
        if !EXPECT_MIXED {
            assert!(!rules19().accepts_op(MIXED_REQUEST, VERSION));
            return;
        }
        let (s, lists) = world(SCOPE_DECISION, 149, 0);
        let approve = vote_child(A, 2, 0, SCOPE_DECISION);
        // First two direct actions survive when the snapshot's 149 misses
        // 150 by one. One mixed request restores the winner and rating rows.
        let low = compare(
            "POLL_LOW",
            &s,
            &lists,
            &[rating_child(), approve.clone(), poll_child()],
            MOMENT,
            Some((codes::POLL_NOT_ELIGIBLE, 4)),
        );
        assert_eq!(low["scalarAfter"]["results"], 1);
        assert_eq!(low["scalarAfter"]["rep"], 1);
        assert_eq!(low["mixedAfter"]["results"], 0);

        // An outgoing rating cannot increase the voter's incoming REP.
        let (s, lists) = world(SCOPE_DECISION, 150, 1);
        // Forked membership input, not a second signer's transaction.
        // Only vary the incoming Art metric the actual group reads.
        let mut before_loss = s.fork();
        let incoming = keys::rating_total(1, &OWNER, 1, &chain_tx::ids::category_id("Art"));
        typed::put(&mut before_loss, &incoming, &RatingTotal { sum: 1, raters: 1 }).unwrap();
        let group =
            compare("GROUP_MET", &before_loss, &lists, &[rating_child(), poll_child(), approve.clone()], MOMENT, None);
        assert_eq!(group["mixedAfter"]["results"], 1);
        let lost = compare(
            "GROUP_LOW",
            &s,
            &lists,
            &[rating_child(), poll_child(), approve.clone()],
            MOMENT,
            Some((codes::NOT_ELIGIBLE, 1)),
        );
        assert_eq!(lost["actions"], group["actions"]);
        assert_eq!(lost["mixed"]["reserve"], group["mixed"]["reserve"]);
        assert_eq!(lost["scalarAfter"]["ballots"], 1);
        assert_eq!(lost["mixedAfter"]["ballots"], 0);

        // Re-read decision and winner limit after the first sibling.
        let (s, lists) = world(SCOPE_DECISION, 150, 0);
        let full = compare(
            "STOP",
            &s,
            &lists,
            &[approve, poll_child(), vote_child(B, 2, 0, SCOPE_DECISION)],
            MOMENT,
            Some((codes::DECISION_NOT_OPEN, 1)),
        );
        assert_eq!(full["scalarAfter"]["results"], 1);
        assert_eq!(full["scalarAfter"]["ballots"], 1);
        assert_eq!(full["mixedAfter"]["status"], status::PUBLISHED);
    }

    #[test]
    fn approve05_release_cannot_rescind_a_settled_winner() {
        if !EXPECT_MIXED {
            assert!(!rules19().accepts_op(MIXED_REQUEST, VERSION));
            return;
        }
        let (mut s, lists) = world(SCOPE_DECISION, 150, 0);
        // The preparatory vote executes at slot 9. Both fixture entries
        // already exist on its slot-8 parent, before the first change.
        let schedule = view(0, [9; 32], 1).schedule;
        let created = schedule.slot_start_ms(8).unwrap();
        let voted = schedule.slot_start_ms(9).unwrap();
        assert!(created < voted && voted < MOMENT);
        for id in [A, B] {
            let mut entry = typed::get::<DecisionItem, _>(&s, &keys::entry(&id)).unwrap();
            assert_eq!(entry.total, 0);
            entry.created_ms = created;
            entry.t_last = created;
            typed::put(&mut s, &keys::entry(&id), &entry).unwrap();
        }
        let first =
            run(&mut s, &lists, &chain_exec::EntryOrdinal::new(), 9, &[vote_child(A, 2, 0, SCOPE_DECISION)], false);
        assert_eq!(first["code"], 0);
        let at = typed::get::<Decision, _>(&s, &keys::decision(&D_ID)).unwrap().next_result_time;
        assert!(at < MOMENT);
        assert_eq!(at, voted);
        let before = snapshot(&s, at);
        assert_eq!(before["results"], 1);
        assert_eq!(before["a"]["value"], 2);
        assert_eq!(before["a"]["prior"], 9);
        let record = compare(
            "RELEASE",
            &s,
            &lists,
            &[rating_child(), poll_child(), vote_child(A, 0, 9, SCOPE_DECISION)],
            at,
            None,
        );
        let after = &record["mixedAfter"];
        assert_eq!(after["results"], 1);
        assert_eq!(after["winner"], before["winner"]);
        assert_eq!(after["status"], status::ENDED);
        assert_eq!(after["a"]["status"], entry_status::WINNER);
        assert_eq!(after["a"]["value"], 0);
        assert_eq!(after["activeVotes"], 0);
        assert_eq!(after["spent"], 0);
    }
}
