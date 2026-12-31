//! Check that introducing the new actions keeps older signed requests usable.
//! Use the same fee, proof, file store and replay checks for each request.
use super::*;
#[path = "earlier_champion.rs"]
mod champion;
#[path = "earlier_ethereum.rs"]
mod ethereum;
#[path = "jobs.rs"]
pub(super) mod jobs;
#[path = "earlier_lines.rs"]
mod lines;
use chain_tx::{
    codes::{NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER, STALE_VERSION as STALE},
    ids::{kind, object_id},
    ops::Op,
    wave_ops::{self as wo, role},
};

impl Run {
    pub(super) fn previous(&mut self, who: u8, action: &Op, expected: u16) -> B32 {
        self.request(who, person(who), (action.code(), action.version()), action.to_value(), expected)
    }
    pub(super) fn funded_day(&mut self) -> u32 {
        use chain_exec::tdh::{lone_cid, Lists, TdhLeaf};
        let day = (self.now / DAY) as u32;
        let mut leaves: Vec<_> = (1..=5)
            .map(|i| {
                let wallet = wallet(i).address();
                TdhLeaf { wallet, cid: lone_cid(&wallet), identity_tdh: 10_000, wallet_tdh: 10_000, wallet_count: 1 }
            })
            .collect();
        leaves.sort_by_key(|v| v.wallet);
        let d = self.lists.insert_lists(day, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
        typed::put(&mut self.s, &keys::tdh_day(day), &d.tdh_day()).unwrap();
        typed::put(&mut self.s, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
        let mut scan: typed::BindingScan = typed::get(&self.s, &keys::binding_scan()).unwrap();
        scan.finished_day = day;
        typed::put(&mut self.s, &keys::binding_scan(), &scan).unwrap();
        day
    }
    pub(super) fn new_wave(&mut self) -> B32 {
        let create = Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() });
        object_id(&self.previous(1, &create, 0), 0, kind::WAVE)
    }
}

#[test]
fn a_group_moderates_a_wave_until_the_controller_closes_it() {
    let mut x = Run::new();
    let create = Op::GroupCreate(wo::GroupCreate { visibility: 1, predicate_mode: 2, ..Default::default() });
    let group_id = object_id(&x.previous(1, &create, 0), 0, kind::GROUP);
    let update = Op::GroupReplace(wo::GroupReplace {
        group_id,
        expected_version: 1,
        predicate_mode: 2,
        clauses: vec![wo::Clause { metric: wo::group::TDH, min: 1, max: 999_999, ..Default::default() }],
        ..Default::default()
    });
    x.previous(2, &update, WRONG_USER);
    x.previous(1, &update, 0);
    x.previous(1, &update, STALE);
    let g: typed::Group = typed::get(&x.s, &keys::group(&group_id)).unwrap();
    assert_eq!((g.controller, g.version), (person(1), 2));
    let w = x.new_wave();
    let member = person(2);
    let grant =
        Op::RoleGrant(wo::RoleGrant { scope_id: w, role: role::MODERATOR, member, expires_at: 0, expected_version: 0 });
    let revoke = Op::RoleRevoke(wo::RoleRevoke { scope_id: w, role: role::MODERATOR, member, expected_version: 1 });
    x.previous(3, &grant, WRONG_USER);
    x.previous(1, &grant, 0);
    x.previous(3, &revoke, WRONG_USER);
    x.previous(2, &revoke, 0);
    assert!(!records::exists(&x.s, &keys::role_grant(&w, role::MODERATOR, &member)).unwrap());
    let policy = Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
        wave_id: w,
        expected_version: 1,
        post_group: wo::GroupRef { group_id, version: 2 },
        ..Default::default()
    }));
    x.previous(2, &policy, WRONG_USER);
    x.previous(1, &policy, 0);
    x.previous(1, &policy, STALE);
    let close = Op::WaveClose(wo::WaveClose { wave_id: w, expected_version: 2, disposition: 1 });
    x.previous(2, &close, WRONG_USER);
    x.previous(1, &close, 0);
    let wave: typed::Wave = typed::get(&x.s, &keys::wave(&w)).unwrap();
    assert_ne!(wave.status, 1);
}

pub(super) fn ranked_decision(w: B32) -> Op {
    let config = wo::DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1000,
        max_vote: 1000,
        first_result: T + DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [81; 32],
        ballots: 1,
        ..Default::default()
    };
    Op::DecisionCreate(Box::new(wo::DecisionCreate {
        wave_id: w,
        expected_version: 1,
        decision: Box::new(config),
        ..Default::default()
    }))
}

#[test]
fn decisions_go_from_a_draft_to_an_archive() {
    let mut x = Run::new();
    x.funded_day();
    let w = x.new_wave();
    let create = ranked_decision(w);
    x.previous(2, &create, WRONG_USER);
    let d = object_id(&x.previous(1, &create, 0), 0, kind::DECISION);
    let open = Op::DecisionOpen(wo::DecisionOpen { decision_id: d, expected_config_version: 1, ..Default::default() });
    x.previous(2, &open, WRONG_USER);
    x.previous(1, &open, 0);
    let pause = Op::WavePauseSet(wo::WavePauseSet {
        decision_id: d,
        expected_config_version: 1,
        start: T + 600_000,
        end: T + 1_800_000,
        reason: 1,
        ..Default::default()
    });
    x.previous(2, &pause, WRONG_USER);
    x.previous(1, &pause, 0);
    let cancel = Op::WavePauseRemove(wo::WavePauseRemove { decision_id: d, pause_id: 1, expected_pause_version: 1 });
    x.previous(2, &cancel, WRONG_USER);
    x.previous(1, &cancel, 0);
    let submit = |key, version| {
        Op::SubmissionCreate(wo::SubmissionCreate {
            decision_id: d,
            expected_config_version: version,
            manifest_hash: [key; 32],
            content_cid: [&[1u8, 0x55, 0x12, 0x20][..], &[key; 32]].concat(),
        })
    };
    x.previous(3, &submit(70, 2), STALE);
    let id = object_id(&x.previous(3, &submit(70, 1), 0), 0, kind::ENTRY);
    let release = Op::VoteRelease(wo::VoteRelease { decision_id: d, voter: person(4) });
    x.previous(2, &release, chain_tx::codes::NOT_FOUND);
    let vote = Op::VoteSet(wo::VoteSet {
        decision_id: d,
        expected_config_version: 1,
        entry_id: id,
        amount: 10,
        prior_vote_version: 0,
        budget_scope: 1,
    });
    x.previous(4, &vote, 0);
    x.previous(2, &release, chain_tx::codes::NO_CHANGE);
    let leave = Op::SubmissionWithdraw(wo::SubmissionWithdraw { entry_id: id, expected_version: 1 });
    x.previous(2, &leave, WRONG_USER);
    x.previous(3, &leave, 0);
    x.previous(2, &release, 0);
    let id = object_id(&x.previous(2, &submit(71, 1), 0), 0, kind::ENTRY);
    let moderate = Op::ModerationDecide(wo::ModerationDecide {
        wave_id: w,
        policy_version: 1,
        action: 1,
        subjects: vec![wo::SubjectRef { subject_id: id, version: 1 }],
        reason_hash: [55; 32],
        until: 0,
    });
    x.previous(3, &moderate, WRONG_USER);
    x.previous(1, &moderate, 0);
    let archive =
        Op::DecisionArchive(wo::DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 });
    x.previous(2, &archive, WRONG_USER);
    x.previous(1, &archive, 0);
    let wave: typed::Wave = typed::get(&x.s, &keys::wave(&w)).unwrap();
    assert_eq!(wave.decisions, 0);
}

#[test]
fn an_open_poll_needs_the_current_day() {
    let mut x = Run::new();
    let day = x.funded_day();
    let wave_id = x.new_wave();
    let poll = |snapshot_day| {
        Op::PollCreate(wo::PollCreate {
            wave_id,
            options_hash: [23; 32],
            option_count: 3,
            max_choices: 2,
            close_time: T + DAY,
            min_tdh: 1,
            only_posters: false,
            snapshot_day,
        })
    };
    x.previous(2, &poll(day), WRONG_USER);
    x.previous(1, &poll(day - 1), STALE);
    let poll_id = object_id(&x.previous(1, &poll(day), 0), 0, kind::POLL);
    let vote =
        Op::PollBallotSet(wo::PollBallotSet { poll_id, selection: 5, prior_version: 0, wallet: wallet(2).address() });
    x.previous(2, &vote, 0);
    let ended = x.expiry_branch(0x0f37);
    let result: typed::ResultRecord = typed::get(&ended.s, &keys::result(&poll_id, T + DAY)).unwrap();
    let hash = chain_exec::decisions::polls::outcome_hash(&poll_id, &[23; 32], 1, &[1, 0, 1]).unwrap();
    assert_eq!(result.outcome_hash, hash);
    assert_eq!(typed::get::<typed::PollCount, _>(&ended.s, &keys::poll_count(&wave_id)).unwrap().open, 0);
}

#[test]
fn rating_on_behalf_of_a_principal_stops_at_revocation() {
    use chain_exec::ptdh::{holder, status};
    use chain_tx::{codes, ops, ptdh_ops as po};
    let mut x = Run::new();
    let day = x.funded_day();
    chain_exec::ptdh::scan::activate_row(&mut x.s).unwrap();
    let grant = |until| {
        Op::PtdhGrant(Box::new(po::PtdhGrant {
            scope: po::GrantScope { flags: po::scope::NIC, ..Default::default() },
            end_day: until,
            grantees: vec![po::PtdhGrantee { kind: holder::PRINCIPAL, id: person(2) }],
            amounts: vec![40],
        }))
    };
    x.previous(1, &grant(day + 1), codes::PTDH_END_DAY);
    let id = object_id(&x.previous(1, &grant(day + 8), 0), 0, kind::PTDH_GRANT);
    let terms = |x: &Run| typed::get::<typed::PtdhGrant, _>(&x.s, &keys::ptdh_grant(&id)).unwrap();
    let original = terms(&x);
    assert_eq!((original.grantor, original.grantee, original.amount), (person(1), person(2), 40));
    assert_eq!((original.status, original.end_day, original.used_nic), (status::ACTIVE, day + 8, 0));
    let grantee = keys::ptdh_by_grantee(holder::PRINCIPAL, &person(2), &id);
    assert!(records::exists(&x.s, &grantee).unwrap());
    let end = Op::PtdhEndSet(po::PtdhEndSet { grant_id: id, end_day: day + 9 });
    x.previous(2, &end, codes::PTDH_NOT_PARTY);
    assert_eq!(terms(&x), original);
    x.previous(1, &end, 0);
    assert_eq!(terms(&x).end_day, day + 9);
    let nic = ops::RatingSet {
        matter: ops::MATTER_NIC,
        target_kind: ops::TARGET_PRINCIPAL,
        target: person(3),
        category: ZERO32,
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    let rate = Op::PtdhRate(po::PtdhRate { grant_id: id, rating: nic.clone() });
    x.previous(4, &rate, codes::PTDH_NOT_GRANTEE);
    assert_eq!(terms(&x).used_nic, 0);
    let at = x.height;
    x.previous(2, &rate, 0);
    assert_eq!(terms(&x).used_nic, 5);
    let rating = |i| keys::rating(&person(i), ops::MATTER_NIC, ops::TARGET_PRINCIPAL, &person(3), &ZERO32);
    let delegated: typed::Rating = typed::get(&x.s, &rating(1)).unwrap();
    assert_eq!((delegated.via_grant, delegated.value, delegated.updated_height), (id, 5, at));
    assert!(!records::exists(&x.s, &rating(2)).unwrap());
    let remove = Op::PtdhRevoke(po::PtdhRevoke { grant_ids: vec![id] });
    x.previous(4, &remove, codes::PTDH_NOT_PARTY);
    x.previous(2, &remove, 0);
    assert!(!records::exists(&x.s, &keys::ptdh_grant(&id)).unwrap());
    assert!(!records::exists(&x.s, &grantee).unwrap());
    x.previous(1, &remove, codes::PTDH_GRANT_ABSENT);
    x.previous(2, &rate, codes::PTDH_GRANT_ABSENT);
    assert_eq!(typed::get::<typed::Rating, _>(&x.s, &rating(1)).unwrap(), delegated);
    x.previous(1, &Op::RatingSet(ops::RatingSet { value: 2, prior_version: at, ..nic }), 0);
    let owned: typed::Rating = typed::get(&x.s, &rating(1)).unwrap();
    assert_eq!((owned.via_grant, owned.value), (ZERO32, 2));
    assert_eq!((x.principal_cash(1), x.principal_cash(2), x.principal_cash(4)), (BAL, BAL, BAL));
}

#[test]
fn a_controlled_escrow_can_only_be_refunded_once_and_when_due() {
    use chain_tx::{
        codes,
        escrow::{controller, template, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund},
    };
    let mut x = Run::new();
    let start = x.cash(1);
    let second = x.cash(2);
    let one = 10u128.pow(18);
    let create = Op::EscrowCreate(Box::new(EscrowCreate {
        template: template::CONTROLLED,
        asset_id: x.cur(),
        target: 3 * one,
        initial_amount: one,
        controller_kind: controller::PRINCIPAL,
        controller: person(1),
        deadline: T + 30 * DAY,
        payouts: vec![EscrowPayout { rank: 0, payee: wallet(4).address(), amount: 3 * one }],
        ..Default::default()
    }));
    let id = ids::escrow_id(&x.previous(1, &create, 0));
    let fund = Op::EscrowFund(EscrowFund { escrow_id: id, amount: one });
    x.previous(2, &fund, WRONG_USER);
    x.previous(1, &fund, 0);
    assert_eq!((x.cash(1), x.cash(2)), (start - 2 * one, second));
    let refund = Op::EscrowRefund(EscrowRefund { escrow_id: id });
    x.now = T + 30 * DAY - 1;
    x.previous(3, &refund, codes::ESCROW_NOT_DUE);
    x.now += 1;
    x.previous(3, &refund, 0);
    assert_eq!((x.cash(1), x.cash(2)), (start, second));
    x.previous(3, &refund, codes::ESCROW_TERMINAL);
}

#[test]
fn release_delivers_a_finalized_claim_to_the_same_anchor() {
    use chain_exec::{consensus::ffg::Finality, handlers::r19_bridge::personal, numbers};
    use chain_tx::r19_bridge as lock;
    let mut x = Run::new();
    x.funded_day();
    for i in [1, 2] {
        let key = keys::address_binding(&wallet(i).address());
        let mut anchor: typed::AddressBinding = typed::get(&x.s, &key).unwrap();
        anchor.via = typed::AddressBinding::ANCHOR;
        typed::put(&mut x.s, &key, &anchor).unwrap();
    }
    let template = [84; 32];
    let asset = chain_tx::bridge::asset_of(&chain_tx::bridge::line_id(1));
    for (token, kind, symbol) in
        [(template, chain_tx::asset_ops::kind::TEMPLATE, "CAMP"), (asset, chain_tx::bridge::ASSET_WRAPPED, "WRAP")]
    {
        typed::put(
            &mut x.s,
            &keys::asset(&token),
            &typed::Asset {
                kind,
                controller: person(1),
                decimals: 18,
                issued: 100,
                cap: 100,
                symbol: symbol.into(),
                ..Default::default()
            },
        )
        .unwrap();
        numbers::assign(&mut x.s, numbers::kind::ASSET, &ZERO32, &token, 0).unwrap();
        money::credit(&mut x.s, HolderKind::Address, &addr(1), &token, 100).unwrap();
    }
    let preimage = [19; 32];
    let create =
        |token| S(vec![b(token), N(70), b(addr(2)), b(lock::secret_hash(&preimage)), N((T + lock::MIN_MS).into())]);
    x.request(1, person(1), (lock::CREATE, 1), create(template), chain_tx::codes::TEST_ASSET_TRANSFER);
    let id = object_id(&x.request(1, person(1), (lock::CREATE, 1), create(asset), 0), 0, 0x0b03);
    let claim = S(vec![b(id), b(preimage)]);
    x.request(2, person(2), (lock::CLAIM, 1), claim, 0);
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 70);
    let to = wallet(2).address();
    assert!(personal::wire_challenge(&x.s, &x.p, &id, &to, x.now).is_err());
    let mut f = Finality::default();
    f.finalized.epoch = x.p.epochs.epoch_at(x.now) + 1;
    f.finalized.root = [88; 32];
    x.now += 3_600_000;
    typed::put(&mut x.s, &keys::finality(), &f).unwrap();
    let stamp = personal::wire_challenge(&x.s, &x.p, &id, &to, x.now).unwrap();
    let receive =
        |amount| S(vec![b(id), b(person(2)), N(1), b(asset), N(amount), b(addr(2)), b(stamp), z(), z(), N(0)]);
    x.request(2, ZERO32, (lock::REFUND, 2), receive(69), 0x2b08);
    x.request(2, ZERO32, (lock::REFUND, 2), receive(70), 0);
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 0);
    assert_eq!(money::balance(&x.s, HolderKind::Address, &addr(2), &asset).unwrap(), 70);
}

impl Run {
    fn wallet_action(&mut self, who: u8, op: &Op, expected: u16) -> B32 {
        self.request(who, ZERO32, (op.code(), op.version()), op.to_value(), expected)
    }
}

#[test]
fn stored_order_cancels_or_clears_once() {
    use chain_exec::handlers::market;
    use chain_tx::market_ops as mo;
    let mut x = Run::new();
    let root = x.units(W, 1, 2, false);
    let mut orders = vec![];
    for serial in 1..=2 {
        let action = Op::OrderCreate(Box::new(mo::OrderCreate {
            side: mo::side::SELL,
            work_id: W,
            class_index: 1,
            serial,
            quantity: 1,
            unit_price: 100,
            end_unit_price: 100,
            pay_asset: x.cur(),
            expires_ms: T + DAY,
            bind: market::unit_bind(&root, 1, serial, &x.unit(W, serial)),
            ..Default::default()
        }));
        orders.push(object_id(&x.wallet_action(1, &action, 0), 0, keys::family::ORDER));
    }
    let cancel = Op::OrderCancel(mo::OrderCancel {
        orders: vec![mo::OrderCancelEntry { form: mo::form::STORED, reference: orders[0], ..Default::default() }],
    });
    x.wallet_action(2, &cancel, WRONG_USER);
    assert_eq!(x.unit(W, 1).lock_ref, orders[0]);
    assert_eq!(x.unit(W, 2).lock_ref, orders[1]);
    x.wallet_action(1, &cancel, 0);
    assert_eq!(x.unit(W, 1).lock_ref, ZERO32);
    assert_eq!(x.unit(W, 2).lock_ref, orders[1]);
    let fill =
        Op::OrderFill(Box::new(mo::OrderFill { order_ref: orders[1], quantity: 1, limit: 120, ..Default::default() }));
    x.wallet_action(1, &fill, chain_tx::codes::SELF_FILL);
    let blk = Block { height: x.height, time_ms: x.now };
    x.wallet_action(2, &fill, 0);
    assert_eq!(x.unit(W, 2).holder, addr(1));
    assert_eq!(market::clear(&mut x.s, &x.p, &blk, &[5; 32]).unwrap().len(), 1);
    assert!(market::clear(&mut x.s, &x.p, &blk, &[5; 32]).unwrap().is_empty());
    assert_eq!(x.unit(W, 1).holder, addr(1));
    assert_eq!(x.unit(W, 2).holder, addr(2));
    assert_eq!(x.cash(2), BAL - 100);
    assert_eq!(x.unit(W, 1).lock_ref, ZERO32);
    assert_eq!(x.unit(W, 2).lock_ref, ZERO32);
}

#[test]
fn a_manager_repairs_a_pending_epoch_once() {
    use chain_tx::{codes, private_groups as pg, testing::SessionKey};
    let mut x = Run::new();
    let group = Op::GroupCreate(wo::GroupCreate {
        visibility: 1,
        predicate_mode: 2,
        includes: vec![wo::Member { kind: 1, value: person(2) }],
        excludes: vec![wo::Member { kind: 1, value: person(3) }],
        ..Default::default()
    });
    let group_id = object_id(&x.previous(1, &group, 0), 0, kind::GROUP);
    let wave = Op::WaveCreate(wo::WaveCreate {
        wave_type: 1,
        read_group: wo::GroupRef { group_id, version: 1 },
        ..Default::default()
    });
    let wave_id = object_id(&x.previous(1, &wave, 0), 0, kind::WAVE);
    let key = |n| SessionKey::from_seed(&[n; 32]).public_key();
    let start = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
        wave_id,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        commit_key: key(5),
        inbox_key: [2; 32],
        relay: [3; 32],
        day_cap: 1,
        pay_until_ms: T + DAY,
    });
    let g = object_id(&x.previous(1, &start, 0), 0, kind::PRIVATE_GROUP);
    x.now += 1;
    let join = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
        g,
        n: 0,
        ref_slot: x.height - 1,
        entry_hash: [2; 32],
        epoch_commitment: [3; 32],
        next_key: key(6),
        next_inbox: [4; 32],
        next_relay: [5; 32],
    }));
    x.previous(2, &join, 0);
    let pending: typed::KeyEpoch = typed::get(&x.s, &keys::key_epoch(&g, 1)).unwrap();
    assert_eq!(pending.status, pg::PENDING);
    let recover = Op::KeyEpochRepair(pg::KeyEpochRepair { g, m: 0, new_key: key(7), cause: pg::CAUSE_INVALID });
    x.previous(3, &recover, codes::REPAIR_NOT_ALLOWED);
    x.previous(1, &recover, 0);
    x.previous(1, &recover, codes::GROUP_RATE);
    let old: typed::KeyEpoch = typed::get(&x.s, &keys::key_epoch(&g, 1)).unwrap();
    assert_eq!(old.status, pg::REPAIRED);
    let state: typed::PrivateGroup = typed::get(&x.s, &keys::private_group(&g)).unwrap();
    assert_eq!((state.epoch, state.top_epoch, state.repairer, state.commit_key), (0, 1, person(1), key(7)));
}

#[test]
fn only_another_wallet_of_the_creator_can_cancel_the_current_release() {
    use chain_exec::{
        membership,
        typed::{Covenant, Power},
    };
    use chain_tx::codes::CANCEL_SAME_WALLET;
    let mut x = Run::new();
    let creator = person(1);
    membership::bind(&mut x.s, &creator, &wallet(11).address(), membership::VIA_JOINED, 2, x.height, x.p.ptdh())
        .unwrap();
    let work = Work {
        status: Work::OPEN,
        birth_currency: x.cur(),
        controller: creator,
        creators: vec![creator],
        class_count: 1,
        ..Default::default()
    };
    let class = NftClass {
        numbering: no::numbering::AT_MINT,
        binding: no::binding::IDENTITY,
        role: no::role::EDITION,
        variation: no::variation::IDENTICAL,
        supply_rule: no::supply::FIXED,
        sale_handler: no::sale::NONE,
        gift_rule: no::gift::FREE,
        cap: 10,
        ..Default::default()
    };
    let power = Power {
        power: no::power::BIND_RELEASE,
        holder: no::holder::CREATOR,
        rule: no::rule::PRIMARY,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &work).unwrap();
    typed::put(&mut x.s, &keys::nft_class(&W, 1), &class).unwrap();
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 2, powers: vec![power] }).unwrap();
    let open = || S(vec![b(W), N(1), N(255), N(1), N(0)]);
    let cancel = |id| S(vec![N(1), b(W), N(7), N(1), N(255), b(id)]);
    x.request(2, person(2), (0x1446, 1), open(), 0x3412);
    let first = x.request(1, creator, (0x1446, 1), open(), 0);
    x.request(1, creator, (0x1415, 2), cancel(first), CANCEL_SAME_WALLET);
    x.request(11, creator, (0x1415, 2), cancel(first), 0);
    let next = x.request(1, creator, (0x1446, 1), open(), 0);
    assert_ne!(next, first);
    x.request(11, creator, (0x1415, 2), cancel(first), 0x341f);
    x.now += 2 * DAY;
    x.request(11, creator, (0x1415, 2), cancel(next), 0x341f);
}

#[test]
fn a_collection_can_opt_in_to_wallet_rights_without_changing_other_collections() {
    let mut x = Run::new();
    let c =
        no::CollectionCreate { conservation_tier: no::tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() };
    let mut fields = c.to_fields();
    fields.push(N(1));
    let tx = x.request(1, person(1), (0x1405, 2), S(fields), 0);
    let id = object_id(&tx, 0, kind::COLLECTION);
    x.create_lot(W, 1, 3);
    let mut work: Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    work.class_count = 1;
    work.mutability = no::mutability::FROZEN;
    let mut class: NftClass = typed::get(&x.s, &keys::nft_class(&W, 1)).unwrap();
    class.supply_rule = no::supply::FIXED;
    typed::put(&mut x.s, &keys::nft_class(&W, 1), &class).unwrap();
    let grant = || S(vec![b(W), N(1), N(0), N(2), N(2), N(0), N(1), b(person(2)), N((T + DAY).into()), N(3), N(0)]);
    x.request(1, person(1), (0x1440, 2), grant(), 0x3470);
    work.collection_id = id;
    typed::put(&mut x.s, &keys::work(&W), &work).unwrap();
    x.request(1, person(1), (0x1440, 2), grant(), 0);
    assert_eq!(x.holding(W, 1).granted, 2);
    let end = || {
        S(vec![
            b(W),
            N(1),
            N(0),
            b(addr(1)),
            S(vec![N(2), N(0), N(3), N(0), b(person(2)), N(T.into()), N((T + DAY).into()), N(0), N(2)]),
        ])
    };
    x.request(1, person(1), (0x1441, 2), end(), 0x3473);
    assert_eq!(x.holding(W, 1).granted, 2);
    x.request(2, person(2), (0x1441, 2), end(), 0);
    assert_eq!(x.holding(W, 1).granted, 0);
    x.request(2, person(2), (0x1441, 2), end(), 0x1002);
}
