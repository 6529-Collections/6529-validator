//! A synthetic register and daily lists supply external inputs. Elections,
//! notices and bounties start empty. Run every update through signed blocks.
use super::*;
use chain_exec::{
    decisions::export,
    jobs, outbox,
    typed::{OutboxEntry, ResultExport, ResultRecord},
};
use chain_state::{queue, records};
use chain_tx::{
    codes, delivery_ops as body,
    eth_input::no_events,
    eth_lines::{events_root, EthEvent, EthEvents, EventKind},
    hash::address_word,
    ids::{self, kind},
    params::OUTBOX_OPEN_REGISTER,
    wave_ops as wo,
};

const SLOTS: u64 = 2880;
const LINE: [u8; 20] = [0x56; 20];
const UNIT: u128 = 1_000_000_000_000_000_000;

pub(crate) fn route() -> Schedule {
    let s = crossing::with_register(OUTBOX_OPEN_REGISTER);
    assert_eq!(s.rules_at(u64::MAX).unwrap().outbox_open_register, 1);
    s
}

pub(crate) fn voter_lists() -> chain_exec::tdh::Lists {
    let mut wallets = validator_wallets();
    wallets.push(wallet(4).address());
    let mut lists = tdh_lists_of(&wallets, 10_000);
    for leaf in &mut lists.leaves {
        leaf.cid = chain_exec::tdh::lone_cid(&leaf.wallet);
    }
    lists
}

impl Story<'_> {
    // The earlier clock knows the wire codes. Verify the lack of dispatch
    // by offering each signed form to its actual next-slot checker.
    fn prior_delivery(&self) {
        use chain_block::frame::{judge::NextSlot, slot_step};
        let slot = self.next();
        let c = &self.chain;
        let (p, inp) = (c.parent(), c.inputs());
        let step = slot_step(&p, slot, &inp).unwrap();
        let check = NextSlot::new(&p, &step, &inp).unwrap().unwrap();
        assert!(!actions::active(check.rules()));
        let id = job_id(0, 2);
        for op in [
            Op::DecisionExport(body::DecisionExport { decision_id: [1; 32], d: self.time() }),
            offer(0, 1, 1),
            claim(id),
            settle(id),
        ] {
            let order = transaction(c, slot, 2, ZERO32, (op.code(), op.version()), op.to_value(), 0);
            let mut writes = check.state(&p).unwrap();
            let initial = writes.diff().clone();
            let mut ru = 0;
            assert_eq!(
                check.tx(&mut writes, &p, &inp, &order.bytes, false, &mut ru),
                Err(chain_exec::ExecError::unsupported_op(op.code()))
            );
            assert_eq!(writes.diff(), &initial);
            assert_eq!(ru, 0);
            println!("DELIVERY_OLD|{slot}|{:04X}|unsupported", op.code());
        }
    }

    // Keep the voter eligible by applying successive days, including the
    // ordinary day agreement once the calendar requires it.
    pub(super) fn voting_prefix(&mut self, cut: u64) {
        self.voting_prefix_from(0, cut);
    }

    pub(super) fn voting_prefix_from(&mut self, first_slot: u64, cut: u64) {
        assert_eq!(first_slot % SLOTS, 0);
        for first in (first_slot..cut).step_by(SLOTS as usize) {
            self.before(first + 300);
            let day = (self.time() / DAY) as u32;
            let d = tdh_day_with(&mut self.chain, day, voter_lists());
            assert_eq!(d, tdh_day_with(&mut self.other, day, voter_lists()));
            let mut system = vec![];
            if self.chain.sched.rules_at(self.next()).unwrap().tdh_agree_mode() == 1 {
                let mut a = attest_all(&self.chain, &d, day);
                let keys: Vec<_> = self.chain.list(day).iter().map(|e| (&e.pubkey, 1)).collect();
                a.aggregate = chain_block::testing::sign(&a.digest(&actions::NET), &keys);
                system.push(a.system_item());
            }
            system.push(d.system_item());
            self.frame(self.next(), None, Body { system, ..Default::default() });
            let meta: typed::Meta = typed::get(&self.chain.state, &keys::meta()).unwrap();
            assert_eq!(meta.tdh_cycle_current, day);
            self.voting_epoch(first);
        }
        self.before(cut - 1);
    }

    fn voting_days(&mut self, cut: u64) {
        self.voting_prefix(cut);
        self.prior_delivery();
        self.before(cut);
    }

    fn voting_epoch(&mut self, first: u64) {
        let t = first + SLOTS - 480;
        self.before(t + 1);
        for i in t..t + 8 {
            self.include_votes(i);
        }
    }

    fn signed_op(&mut self, i: u8, principal: B32, op: &Op, rc: u16, flow: (u128, u128)) -> B32 {
        let order = transaction(&self.chain, self.next(), i, principal, (op.code(), op.version()), op.to_value(), rc);
        self.submit_signed(order, principal, flow)
    }

    fn decision_vote(&mut self, result: u64) -> (B32, B32) {
        let create = Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() });
        let wave_id = object_id(&self.signed_op(1, person(1), &create, 0, (0, 0)), 0, kind::WAVE);
        let config = wo::DecisionConfig {
            kind: 1,
            credit_source: 1,
            credit_scope: 1,
            credit_mode: 1,
            min_vote: -1000,
            max_vote: 1000,
            first_result: result,
            gaps: vec![DAY],
            rolling: true,
            time_lock: 3_600_000,
            winners_per_result: 1,
            max_entries_per_author: 3,
            outcome_template_hash: [81; 32],
            ballots: 1,
            ..Default::default()
        };
        let create = Op::DecisionCreate(Box::new(wo::DecisionCreate {
            wave_id,
            expected_version: 1,
            decision: Box::new(config),
            ..Default::default()
        }));
        let decision_id = object_id(&self.signed_op(1, person(1), &create, 0, (0, 0)), 0, kind::DECISION);
        let settings = Op::DecisionExportSet(wo::DecisionExportSet {
            wave_id,
            decision_id,
            expected_export_version: 0,
            export_line: LINE,
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        });
        self.signed_op(2, person(2), &settings, codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
        self.signed_op(1, person(1), &settings, 0, (0, 0));
        let open = Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() });
        self.signed_op(1, person(1), &open, 0, (0, 0));
        let submit = Op::SubmissionCreate(wo::SubmissionCreate {
            decision_id,
            expected_config_version: 1,
            manifest_hash: [70; 32],
            content_cid: [&[1u8, 0x55, 0x12, 0x20][..], &[70; 32]].concat(),
        });
        let entry_id = object_id(&self.signed_op(3, person(3), &submit, 0, (0, 0)), 0, kind::ENTRY);
        let vote = Op::VoteSet(wo::VoteSet {
            decision_id,
            expected_config_version: 1,
            entry_id,
            amount: 10,
            prior_vote_version: 0,
            budget_scope: 1,
        });
        self.signed_op(4, person(4), &vote, 0, (0, 0));
        (decision_id, entry_id)
    }

    fn decision_result(&mut self, (decision_id, entry): (B32, B32), time: u64) {
        let end = Op::SettlementRequest(wo::SettlementRequest { decision_id, occurrence: 0, max_entries: 10 });
        self.signed_op(5, ZERO32, &end, 0, (0, 0));
        let result: ResultRecord = typed::get(&self.chain.state, &keys::result(&decision_id, time)).unwrap();
        assert!(export::exported(&result));
        assert_eq!(result.winners[0].entry_id, entry);
    }
}

fn job_id(index: u64, i: u8) -> B32 {
    body::job_id(index, &wallet(i).address())
}

fn offer(index: u64, start: u128, max: u128) -> Op {
    Op::DeliveryJobFund(body::DeliveryJobFund { index, start_amount: start, max_amount: max, rise_sec: 120 })
}

fn settle(id: B32) -> Op {
    Op::DeliveryJobSettle(body::DeliveryJobSettle { job_id: id })
}

fn claim(id: B32) -> Op {
    Op::DeliveryFeeClaim(body::DeliveryFeeClaim { job_id: id })
}

impl Story<'_> {
    fn cash(&self, i: u8) -> u128 {
        money::balance(&self.chain.state, HolderKind::Address, &addr(i), &self.cur()).unwrap()
    }
    fn locked(&self, id: B32) -> u128 {
        money::balance(&self.chain.state, HolderKind::Escrow, &id, &self.cur()).unwrap()
    }

    fn offer(&mut self, index: u64, i: u8, start: u128, max: u128) -> B32 {
        let id = job_id(index, i);
        self.signed_op(i, ZERO32, &offer(index, start, max), 0, (max, 0));
        let row = jobs::job(&self.chain.state, &id).unwrap().unwrap();
        assert_eq!((row.status, row.index, row.funder, row.max_amount), (jobs::OPEN, index, wallet(i).address(), max));
        assert_eq!(self.locked(id), max);
        id
    }

    fn export_winner(&mut self, d: B32, t: u64, index: u64) -> OutboxEntry {
        let op = Op::DecisionExport(body::DecisionExport { decision_id: d, d: t });
        let now = self.time() / 1000;
        let tx = self.signed_op(5, ZERO32, &op, 0, (0, 0));
        let entry: OutboxEntry = typed::get(&self.chain.state, &keys::outbox_entry(index)).unwrap();
        let result: ResultRecord = typed::get(&self.chain.state, &keys::result(&d, t)).unwrap();
        assert_eq!(entry.origin, tx);
        assert_eq!(entry.line, LINE);
        assert_eq!(entry.kind, chain_tx::outbox::kind::DECISION);
        assert_eq!(entry.not_before, now);
        assert_eq!(entry.data_hash, body::data_hash(&d, t, &result.outcome_hash, &export::winners_hash(&result)));
        assert_eq!(entry.hook_ref, ids::result_id(&d, t));
        assert_eq!(self.export_status(&entry), ResultExport { index, status: jobs::PENDING_X });
        self.signed_op(5, ZERO32, &op, codes::RESULT_EXPORTED, (0, 0));
        assert_eq!(outbox::count(&self.chain.state).unwrap(), index + 1);
        entry
    }

    fn export_status(&self, e: &OutboxEntry) -> ResultExport {
        typed::get(&self.chain.state, &keys::result_export(&e.hook_ref)).unwrap()
    }
}

impl Story<'_> {
    fn head_at(&mut self, timestamp: u64, n: u64, root: B32) {
        let clock = &self.chain.sched;
        let at = timestamp * 1000 + u64::from(clock.rules_at(self.next()).unwrap().eth_min_age_ms);
        let slot = clock.slot_at_ms(at).unwrap();
        assert_eq!(clock.slot_start_ms(slot), Some(at));
        self.before(slot);
        self.head(n, [0x55; 32], root);
    }

    fn consume_notices(&mut self, e: &OutboxEntry, bound: &OutboxEntry) {
        let event = |log_index, index, id, i| EthEvent {
            line: 1,
            block_number: 70,
            log_index,
            topics: vec![EventKind::Consumed.topic0()],
            data_length: 128,
            data: [address_word(&LINE), uint_word(index), id, addr(i)].concat(),
        };
        let events = vec![
            event(0, 0, [99; 32], 1),
            event(1, 0, e.entry_id, 6),
            event(2, 0, e.entry_id, 5),
            event(3, 1, bound.entry_id, 5),
        ];
        let leaves = events.iter().map(|i| i.leaf(&crossing::REGISTER)).collect::<Vec<_>>();
        let at = e.not_before + u64::from(e.notice_sec) + 60;
        self.head_at(at, 96, events_root(&leaves));
        let bundle = EthEvents { number: 96, first: 0, events, rest: no_events() };
        self.frame(self.next(), None, Body { system: vec![bundle.system_item()], ..Default::default() });
        for (index, row) in [(0, e), (1, bound)] {
            assert_eq!(self.export_status(row), ResultExport { index, status: jobs::EXECUTED_X });
            assert!(!records::exists(&self.chain.state, &keys::outbox_entry(index)).unwrap());
            assert_eq!(jobs::entry_jobs(&self.chain.state, index).unwrap(), None);
        }
    }
}

impl Story<'_> {
    // Claim validation precedes fee reservation. Refusal here cannot
    // charge a different account, take a nonce or close the job.
    fn denied_claim(&self, who: u8, id: B32, why: u16) {
        let c = &self.chain;
        let slot = self.next();
        let op = claim(id);
        let order = transaction(c, slot, who, ZERO32, (op.code(), op.version()), op.to_value(), 0);
        self.reject_signed(order, why);
    }

    fn earned(&mut self, paid: B32, left: B32) -> u64 {
        let earned = jobs::job(&self.chain.state, &paid).unwrap().unwrap();
        assert_eq!((earned.status, earned.pay, earned.relayer), (jobs::EARNED, 3 * UNIT, wallet(6).address()));
        let b = jobs::job(&self.chain.state, &left).unwrap().unwrap();
        assert_eq!((b.claim_end_ms, b.status, b.pay), (earned.claim_end_ms, jobs::EARNED, 1));
        self.denied_claim(5, paid, codes::NOT_RELAYER);
        self.denied_claim(6, paid, codes::RELAYER_NOT_BOUND);
        // The unbound courier starts empty. A signed pending transfer
        // funds its identity creation. The earnings cover only the claim.
        let send = Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
            asset_id: self.cur(),
            amount: 20 * UNIT,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: addr(6),
            memo: ZERO32,
        });
        self.signed_op(1, ZERO32, &send, 0, (20 * UNIT, 0));
        assert_eq!(self.cash(6), 0);
        let take = Op::PendingClaim(chain_tx::ops::PendingClaim { pending_ids: vec![ids::pending_id(&addr(1), 0)] });
        self.signed_op(6, ZERO32, &take, 0, (0, 20 * UNIT));
        let identity = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        });
        self.signed_op(6, ZERO32, &identity, 0, (0, 0));
        assert!(money::bound_to(&self.chain.state, &wallet(6).address()).unwrap().is_some());
        self.denied_claim(6, left, codes::FEE_UNCOVERED);
        self.signed_op(6, ZERO32, &claim(paid), 0, (0, 3 * UNIT));
        self.denied_claim(6, paid, codes::NOT_FOUND);
        assert_eq!(self.locked(paid), 0);
        assert_eq!(jobs::job(&self.chain.state, &paid).unwrap(), None);
        earned.claim_end_ms
    }
}

impl Story<'_> {
    fn at_time(&mut self, ms: u64) {
        let s = &self.chain.sched;
        let slot = s.slot_at_ms(ms).unwrap();
        assert_eq!(s.slot_start_ms(slot), Some(ms));
        self.before(slot);
    }

    fn timer(&self, expected: queue::Item) -> (u64, u64) {
        assert_eq!(expected.kind, queue::DELIVERY_JOB_END);
        let q = queue::EXPIRY;
        let day = expected.due_time / DAY;
        let state = &self.chain.state;
        let n = queue::bucket_count(state, q, day).unwrap();
        let found = (0..n).filter(|&i| queue::item(state, q, day, i).unwrap() == expected).collect::<Vec<_>>();
        let [i] = found[..] else { panic!("timer {expected:?} appears {} times", found.len()) };
        (day, i)
    }

    // Re-execute the actual due records on a fork and a compact witness.
    // Compare the effects with the following ordinary block. Only the block
    // removes the queue records and changes either live reader.
    fn run_timers(&mut self, timers: [(u64, u64); 2]) {
        use chain_exec::{items, Block, EntryOrdinal, Env};
        use chain_state::{state::StateView, Overlay};
        let slot = self.next();
        let c = &self.chain;
        let p = Params::lone(c.sched.rules_at(slot).unwrap().clone());
        let block = Block { height: c.height + 1, time_ms: self.time() };
        let (diff, (), keys, size) = receipt::replay(&c.state, |view| {
            let mut writes = Overlay::new(view);
            let env = Env { params: &p, block, tdh: &c.tdh, entry_ordinal: &EntryOrdinal::new() };
            for (day, seq) in timers {
                assert_eq!(block.time_ms, (day + 1) * DAY);
                let timer = queue::item(view, queue::EXPIRY, day, seq).unwrap();
                assert_eq!(timer.kind, queue::DELIVERY_JOB_END);
                items::run_item_at(&mut writes, &timer, &env).unwrap();
            }
            (writes.into_diff(), ())
        });
        self.block(slot, None);
        for (k, v) in diff {
            assert_eq!(self.chain.state.get(&k).unwrap(), v);
        }
        for (day, seq) in timers {
            let k = keys::queue_item(queue::EXPIRY, day, seq);
            assert!(!records::exists(&self.chain.state, &k).unwrap());
        }
        println!("DELIVERY_DUE|{slot}|0F79|{keys}|{size}");
    }

    fn missed_jobs(&mut self, miss: &OutboxEntry, manual: &OutboxEntry) {
        let missed = job_id(2, 4);
        let a = job_id(3, 2);
        let b = job_id(3, 4);
        let timer = jobs::jobs_item(2, miss.expires_at);
        let run_at = (timer.due_time / DAY + 1) * DAY;
        let timers = [self.timer(timer), self.timer(jobs::jobs_item(3, manual.expires_at))];
        assert!(miss.expires_at < manual.expires_at);
        while self.time() / DAY < miss.expires_at * 1000 / DAY {
            let day = self.next() / SLOTS;
            self.voting_epoch(day * SLOTS);
            self.before((day + 1) * SLOTS);
        }

        // A head at one deadline is still short of its neighbor. The
        // first entry can expire but neither escrow returns immediately.
        self.head_at(miss.expires_at, 128, no_events());
        assert!(jobs::would_end(&self.chain.state, 2).unwrap());
        assert!(!jobs::would_end(&self.chain.state, 3).unwrap());
        self.signed_op(5, ZERO32, &offer(2, UNIT, UNIT), codes::ENTRY_CLOSED, (0, 0));
        self.signed_op(5, ZERO32, &settle(a), codes::ENTRY_PENDING, (0, 0));
        while self.time() / DAY + 1 < run_at / DAY {
            let day = self.next() / SLOTS;
            self.voting_epoch(day * SLOTS);
            self.before((day + 1) * SLOTS);
        }
        self.voting_epoch(self.next() / SLOTS * SLOTS);
        self.at_time(run_at);
        assert_eq!(self.locked(missed), 7 * UNIT);
        assert!(!records::exists(&self.chain.state, &keys::outbox_entry(2)).unwrap());
        let before = self.cash(4);
        self.run_timers(timers);
        assert_eq!((self.locked(missed), self.cash(4)), (0, before + 7 * UNIT));
        assert!(jobs::job(&self.chain.state, &missed).unwrap().is_none());
        assert!(jobs::entry_jobs(&self.chain.state, 2).unwrap().is_none());
        assert!(!records::exists(&self.chain.state, &keys::result_export(&miss.hook_ref)).unwrap());
        assert_eq!((self.locked(a), self.locked(b)), (5 * UNIT, 6 * UNIT));
        assert_eq!(self.export_status(manual), ResultExport { index: 3, status: jobs::PENDING_X });
        println!("DELIVERY_TIMER|{}|0F79|JOBS|returned|pending", self.chain.slot);
        self.signed_op(5, ZERO32, &settle(missed), codes::NOT_FOUND, (0, 0));
        self.signed_op(5, ZERO32, &settle(a), codes::ENTRY_PENDING, (0, 0));

        // Any fee payer can settle once the line catches up. Neither
        // funder's refund can be redirected to that caller.
        self.head(160, [0x55; 32], no_events());
        let before = (self.cash(2), self.cash(4));
        self.signed_op(5, ZERO32, &settle(a), 0, (0, 0));
        assert_eq!((self.cash(2), self.cash(4)), (before.0 + 5 * UNIT, before.1 + 6 * UNIT));
        assert_eq!((self.locked(a), self.locked(b)), (0, 0));
        for id in [a, b] {
            assert!(jobs::job(&self.chain.state, &id).unwrap().is_none());
        }
        assert!(jobs::entry_jobs(&self.chain.state, 3).unwrap().is_none());
        assert!(!records::exists(&self.chain.state, &keys::result_export(&manual.hook_ref)).unwrap());
        assert!(!records::exists(&self.chain.state, &keys::outbox_entry(3)).unwrap());
        self.signed_op(5, ZERO32, &settle(b), codes::NOT_FOUND, (0, 0));
    }

    fn expire_unclaimed(&mut self, paid: B32, left: B32, deadline: u64) {
        let timers = [paid, left].map(|id| self.timer(jobs::claim_end_item(&id, deadline)));
        self.at_time(deadline);
        self.denied_claim(6, left, codes::JOB_STATE);
        self.at_time((deadline / DAY + 1) * DAY);
        let before = (self.cash(2), self.cash(3), self.cash(6));
        assert_eq!(self.locked(left), 1);
        self.run_timers(timers);
        assert_eq!((self.cash(2), self.cash(3), self.cash(6)), (before.0, before.1 + 1, before.2));
        assert_eq!(self.locked(left), 0);
        self.denied_claim(6, left, codes::NOT_FOUND);
        println!("DELIVERY_TIMER|{}|0F79|CLAIM_END|nothing|returned", self.chain.slot);
    }
}

pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = route();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "DELIVERY",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    assert_eq!(life.chain.root, life.other.root);
    life.voting_days(cut);
    let result = life.time() + DAY;
    let decisions = [(); 4].map(|_| life.decision_vote(result));
    life.voting_epoch(cut);
    life.before(cut + SLOTS);
    for d in decisions {
        life.decision_result(d, result);
    }
    let first = Op::DecisionExport(body::DecisionExport { decision_id: decisions[0].0, d: result });
    life.signed_op(5, ZERO32, &first, codes::REGISTER_NOT_LIVE, (0, 0));
    assert_eq!(outbox::count(&life.chain.state).unwrap(), 0);
    life.prove_register();
    let [unbound, bound, miss, manual] = [0, 1, 2, 3].map(|n| life.export_winner(decisions[n].0, result, n as u64));
    let paid = life.offer(0, 2, 2 * UNIT, 4 * UNIT);
    life.signed_op(2, ZERO32, &offer(0, 2 * UNIT, 5 * UNIT), codes::JOB_EXISTS, (0, 0));
    let left = life.offer(0, 3, 1, 1);
    let direct = life.offer(1, 3, UNIT, UNIT);
    life.offer(2, 4, UNIT, 7 * UNIT);
    let settle_a = life.offer(3, 2, UNIT, 5 * UNIT);
    life.offer(3, 4, UNIT, 6 * UNIT);
    life.signed_op(5, ZERO32, &settle(settle_a), codes::ENTRY_PENDING, (0, 0));
    life.voting_epoch(cut + SLOTS);
    let before = (life.cash(2), life.cash(5));
    life.consume_notices(&unbound, &bound);
    assert_eq!((life.cash(2), life.cash(5)), (before.0 + UNIT, before.1 + UNIT));
    assert_eq!((life.locked(paid), life.locked(left), life.locked(direct)), (3 * UNIT, 1, 0));
    assert_eq!(life.cash(6), 0);
    assert_eq!(jobs::job(&life.chain.state, &direct).unwrap(), None);
    life.signed_op(5, ZERO32, &first, codes::RESULT_EXPORTED, (0, 0));
    life.signed_op(2, ZERO32, &settle(paid), codes::JOB_STATE, (0, 0));
    let deadline = life.earned(paid, left);
    life.missed_jobs(&miss, &manual);
    life.expire_unclaimed(paid, left, deadline);
    for code in 0x0d09..=0x0d0c {
        assert!(life.ok.contains(&code));
        // A failed delivery fee claim is always refused before charging.
        assert_eq!(life.refused.contains(&code), code != 0x0d0b);
    }
    println!(
        "DELIVERY_END|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.chain.slot - cut,
        chain_tx::hash::hex(&life.chain.root)
    );
}
