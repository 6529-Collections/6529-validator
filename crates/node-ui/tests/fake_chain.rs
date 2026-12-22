//! The fake node's chain stories (src/fake/chain.rs) as the page reads
//! them: every route's answer for every story, at one fixed moment, kept in
//! tools/fakechain.json. This test checks that file is what the fake
//! answers now, so tools/fakechain16.test.mjs renders the page's own logic
//! on exactly these answers. Each answer also round-trips through
//! node-api's types.
//!
//! After a change to the fake, write the file again:
//!
//! ```text
//! FAKECHAIN_WRITE=1 cargo test -p node-ui --test fake_chain
//! ```

use node_api::chain::{
    AddressView, Amount, AuthorizationDraft, AuthorizationDraftRequest, AuthorizationView, AwardDays, AwardsView,
    BlockId, BlockState, ChainAccount, ChainApi, ChainBlock, ChainDays, ChainMe, ChainView, Coverage, Find,
    NetworkBlocks, NetworkDay, NetworkDays, Transfer, TransferDraft, TransferDraftRequest, TransferList, TransferState,
    TurnOutcome, TxList, TxView,
};
use node_ui::fake::chain::{ChainStory, FakeChain, TdhStory, CONTRACT, NO_TDH_WALLET, PAID};
use node_ui::fake::ACCOUNT;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::Path;

const E: u128 = 1_000_000_000_000_000_000;

/// Each story's moment, the one its screenshots show (tools/chainshots.mjs):
/// most on Thu 10 Dec 2026 at 14:32 UTC, 20 days into a chain that started
/// Fri 20 Nov; the chain's first day; four days before it; and Wed 10 Feb
/// 2027, 40 days after the switch.
fn moment(s: ChainStory) -> (u32, u64) {
    let at = |day: u32, h: u64, m: u64| (day, u64::from(day) * 86_400_000 + (h * 60 + m) * 60_000);
    match s {
        ChainStory::After6529 => at(20_859, 9, 41),
        ChainStory::FirstDay => at(20_777, 14, 32),
        ChainStory::BeforeStart => at(20_773, 14, 30),
        // two days before the same chain's start, its cut ahead; and the
        // same moment as BeforeStart with no genesis set
        ChainStory::Genesis => at(20_775, 14, 30),
        ChainStory::NoGenesis => at(20_773, 14, 30),
        // the spec's offRosterLog cases: Z5 off the roster, Z3 back on it
        ChainStory::OffRoster => at(20_780, 14, 32),
        ChainStory::Rejoined => at(20_782, 14, 32),
        ChainStory::RejoinedPaid => at(20_783, 14, 32),
        _ => at(20_797, 14, 32),
    }
}

/// A value as JSON, after checking it reads back as its own type.
fn rt<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(v: &T) -> Value {
    let j = serde_json::to_value(v).expect("serializes");
    let back: T = serde_json::from_value(j.clone()).expect("reads back");
    assert_eq!(&back, v, "round trip");
    j
}

fn story(s: ChainStory) -> Value {
    let (day, now) = moment(s);
    let c = FakeChain::new(s, day, now, "Mac mini").with_wall_clock(now);
    let chain: ChainView = c.chain();
    let mut o = Map::new();
    o.insert("now".into(), json!(now));
    o.insert("chain".into(), rt(&chain));
    o.insert("awards".into(), c.awards().ok().map_or(Value::Null, |a: AwardsView| rt(&a)));
    o.insert("days".into(), c.award_days(None, None).ok().map_or(Value::Null, |d: AwardDays| rt(&d)));
    let list: Option<TransferList> = c.transfers(None, 20).ok();
    o.insert("transfers".into(), list.as_ref().map_or(Value::Null, rt));
    // each transfer as GET /transfers/{id} answers it
    let mut one = Map::new();
    for t in list.map(|l| l.transfers).unwrap_or_default() {
        let got: Transfer = c.transfer(&t.id).expect("each listed transfer is found");
        one.insert(t.id.clone(), rt(&got));
    }
    o.insert("transfer".into(), Value::Object(one));
    // the latest send in each state, for the Send screens
    let mut examples = Map::new();
    for t in c.send_examples() {
        let got: Transfer = c.transfer(&t.id).expect("each example is found");
        let state = serde_json::to_value(t.state).expect("a state");
        examples.insert(state.as_str().unwrap_or("?").to_string(), rt(&got));
    }
    o.insert("examples".into(), Value::Object(examples));
    let addr: AddressView = c.address(PAID).expect("an address");
    let contract: AddressView = c.address(CONTRACT).expect("a contract");
    o.insert("address".into(), json!({ "paid": rt(&addr), "contract": rt(&contract) }));
    let auth: AuthorizationView = c.authorization(ACCOUNT).expect("the holder's wallet");
    let none: AuthorizationView = c.authorization(NO_TDH_WALLET).expect("a wallet with no TDH");
    let states: Vec<Value> = c.auth_states().iter().map(rt).collect();
    let key_change: Vec<Value> = c.auth_key_change().iter().map(rt).collect();
    o.insert(
        "auth".into(),
        json!({ "holder": rt(&auth), "no_tdh": rt(&none), "states": states, "key_change": key_change }),
    );
    let me: ChainMe = c.me().expect("this computer's keys");
    o.insert("me".into(), rt(&me));
    let draft: Option<TransferDraft> = c.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(1_000 * E))).ok();
    o.insert("draft".into(), serde_json::to_value(&draft).expect("a draft"));
    let auth_draft: Option<AuthorizationDraft> =
        c.draft_authorization(AuthorizationDraftRequest { wallet: ACCOUNT.into() }).ok();
    o.insert("auth_draft".into(), serde_json::to_value(&auth_draft).expect("an authorization draft"));
    o.insert("network".into(), network(&c, s, day));
    o.insert("explorer".into(), explorer(&c, s));
    Value::Object(o)
}

/// The block explorer's routes, for the live story: a search by prefix, by
/// height and by date; blocks final and not, one before votes were
/// recorded, one off the chain; transactions done, failed, with no result
/// recorded and this computer's own; accounts this computer's, a
/// validator's with a fault, a holder's that doesn't validate; and a
/// validator's transfers. Null for the other stories.
fn explorer(c: &FakeChain, s: ChainStory) -> Value {
    if s != ChainStory::Live {
        return Value::Null;
    }
    let chain = c.chain();
    let head = chain.head.expect("a head");
    let fin = chain.finalized.expect("a final block").height;
    let block = |h: u64| -> ChainBlock { c.block(&BlockId::Height(h)).expect("a block on the chain") };
    // a final block with two transactions, its votes recorded
    let busy = (fin.saturating_sub(400)..=fin).rev().map(block).find(|b| b.transactions.len() == 2).expect("two");
    // the chain's first block with a transaction: its result not recorded
    let early = (1..=head.height).map(block).find(|b| !b.transactions.is_empty()).expect("an early transfer");
    let failed = (1..=fin)
        .rev()
        .step_by(3)
        .map(block)
        .flat_map(|b| b.transactions)
        .find(|t| t.state == TransferState::Failed)
        .expect("a failed transfer");
    let own = c.transfers(None, 20).expect("the list").transfers[0].id.clone();
    let fork = (1..=head.slot.saturating_sub(2)).rev().find(|s| s % 720 == 365).expect("a lost slot");
    let off = c.find(&node_ui::fake::chain::fork_root_of(fork)).expect("a search").matches;
    let tx = |id: &str| -> Value { rt::<TxView>(&c.tx(id).expect("a transaction")) };
    let account = |a: &str| -> Value { rt::<ChainAccount>(&c.account(a).expect("an account")) };
    let find = |q: &str| -> Value { rt::<Find>(&c.find(q).expect("a search")) };
    let validator = node_ui::fake::chain::network_account(3);
    let holder = node_ui::fake::chain::holder_account(1);
    let mut blocks = Map::new();
    for b in [block(head.height), busy.clone(), block(100), early.clone()] {
        assert!(b.state != BlockState::OffChain);
        blocks.insert(b.height.to_string(), rt(&b));
    }
    let off_block = c.block(&BlockId::Root(node_ui::fake::chain::fork_root_of(fork))).expect("held off the chain");
    json!({
        "find": {
            "prefix": find(&busy.root[..6]),
            "height": find(&busy.height.to_string()),
            "date": find("8 Dec"),
            "account": find(ACCOUNT),
            "nothing": find("0xffffffff"),
            "several": find("0x5eed"),
            "off_chain": serde_json::to_value(&off).expect("matches"),
        },
        "blocks": Value::Object(blocks),
        "off_chain": rt(&off_block),
        "tx": {
            "done": tx(&busy.transactions[0].id),
            "failed": tx(&failed.id),
            "not_recorded": tx(&early.transactions[0].id),
            "own": tx(&own),
        },
        "account": {
            "own": account(ACCOUNT),
            "validator": account(&validator),
            "holder": account(&holder),
        },
        "account_transfers": rt::<TransferList>(&c.account_transfers(&validator, None, 5).expect("a page")),
        "account_txs": rt::<TxList>(&c.account_txs(&validator, None, 5).expect("a page")),
    })
}

/// The network awards routes, for the stories the network page draws: the
/// days, and of them yesterday, today, a day inside the lumped walk and
/// its last day, a day before blocks and votes were recorded and the day
/// they start, with the blocks of yesterday and of that part day (the
/// live story); yesterday alone after the switch; the first day; and the
/// engine off. Null for the other stories.
fn network(c: &FakeChain, s: ChainStory, today: u32) -> Value {
    if !matches!(s, ChainStory::Live | ChainStory::FirstDay | ChainStory::After6529 | ChainStory::Off) {
        return Value::Null;
    }
    let Ok(days) = c.network_days(None, None, 30) else { return json!({ "days": null }) };
    let days: NetworkDays = days;
    let first = days.first_day.unwrap_or(today);
    let mut picked: Vec<u32> = vec![today, today.saturating_sub(1), first + 12, first + 13, first + 2, first + 5];
    // After the switch: the days in both currencies, and yesterday alone.
    if s == ChainStory::After6529 {
        picked = vec![today.saturating_sub(1)];
    }
    picked.retain(|d| *d >= first && *d <= today);
    picked.sort_unstable();
    picked.dedup();
    let mut one = Map::new();
    for d in &picked {
        let got: NetworkDay = c.network_day(*d, 0, 250).expect("a day on the chain");
        one.insert(d.to_string(), rt(&got));
    }
    let mut blocks = Map::new();
    let shown = if s == ChainStory::Live { vec![today.saturating_sub(1), first + 5] } else { Vec::new() };
    for d in shown.into_iter().filter(|d| picked.contains(d)) {
        let got: NetworkBlocks = c.network_blocks(d, None, 12, None).expect("a day's blocks");
        blocks.insert(d.to_string(), rt(&got));
    }
    json!({ "days": rt(&days), "day": Value::Object(one), "blocks": Value::Object(blocks) })
}

/// The fake's three network routes agree: a recorded day's per-key blocks
/// and votes are its blocks' rows summed, its paid figure is its keys',
/// and the day's blocks are those recorded plus those not.
#[test]
fn the_fakes_network_routes_agree() {
    let (today, now) = moment(ChainStory::Live);
    let c = FakeChain::new(ChainStory::Live, today, now, "Mac mini").with_wall_clock(now);
    let days = c.network_days(None, None, 64).unwrap();
    let first = days.first_day.unwrap();
    for d in [today - 1, first + 5, first + 13] {
        let day = c.network_day(d, 0, 1_000).unwrap();
        let mut rows = Vec::new();
        let mut after = None;
        loop {
            let page = c.network_blocks(d, after, 240, None).unwrap();
            assert_eq!(page.blocks, day.blocks);
            rows.extend(page.rows);
            match page.next_after_slot {
                Some(s) => after = Some(s),
                None => break,
            }
        }
        let recorded = c.network_blocks(d, None, 240, None).unwrap();
        assert_eq!(rows.len() as u32 + recorded.not_recorded.unwrap(), day.blocks.unwrap(), "day {d}");
        for k in day.keys.iter().filter(|k| k.key_id.is_some()) {
            let id = k.key_id.as_ref().unwrap();
            let made = rows.iter().filter(|r| &r.proposer.key_id == id).count() as u32;
            assert_eq!(k.blocks, Some(made), "day {d}: each key's blocks are its rows");
        }
        if let Some(p) = &day.paid {
            let sum: u128 = day.keys.iter().filter_map(|k| k.paid.as_ref()).map(|p| p.award.total.0).sum();
            assert_eq!(p.award.total.0, sum, "day {d}: the paid figure is its keys'");
        }
        assert_eq!(day.recorded.blocks == Coverage::Part, d == first + 5);
    }
    let inside = c.network_day(first + 12, 0, 1_000).unwrap();
    assert_eq!((inside.paid.as_ref(), inside.paid_with.clone()), (None, vec![first + 13]));
    let last = c.network_day(first + 13, 0, 1_000).unwrap();
    assert_eq!(last.paid_for.map(|p| (p.first_day, p.last_day)), Some((Some(first + 11), first + 13)));
    let before = c.network_day(first + 2, 0, 1_000).unwrap();
    assert_eq!((before.recorded.votes, before.votes.as_ref()), (Coverage::None, None));
    assert_eq!(before.paid_for.map(|p| p.first_day), Some(None));
}

/// The Chain page reads one story (the design review, 15 Nov 2026: its
/// headline said 7 blocks beside a table of hundreds): today's blocks and
/// votes in GET /awards are this account's blocks and its votes with weight
/// in the head's day's GET /awards/network/day/{d}/blocks, and every own
/// turn made or still checked is one of those blocks.
#[test]
fn the_chain_pages_headline_strip_and_table_agree() {
    let mine = |a: Option<&str>| a.is_some_and(|x| x.eq_ignore_ascii_case(ACCOUNT));
    let mut checked = 0;
    for s in ChainStory::ALL {
        let (today, now) = moment(s);
        let c = FakeChain::new(s, today, now, "Mac mini").with_wall_clock(now);
        let (Ok(a), chain) = (c.awards(), c.chain()) else { continue };
        let (Some(t), Some(head)) = (a.today, chain.head.as_ref()) else { continue };
        let day = u32::try_from(head.time / 86_400_000).unwrap();
        let Ok(page) = c.network_blocks(day, None, 240, None) else { continue };
        let mut rows = page.rows;
        let mut after = page.next_after_slot;
        while let Some(sl) = after {
            let p = c.network_blocks(day, Some(sl), 240, None).unwrap();
            rows.extend(p.rows);
            after = p.next_after_slot;
        }
        let made = rows.iter().filter(|r| mine(r.proposer.account.as_deref())).count() as u32;
        let votes = rows.iter().flat_map(|r| &r.votes).filter(|v| v.w.0 > 0 && mine(Some(&v.account))).count() as u32;
        assert_eq!(t.blocks, made, "{}: blocks", s.name());
        assert_eq!(t.votes, votes, "{}: votes", s.name());
        if !chain.proposes {
            assert_eq!(made, 0, "{}: a validator that only votes made no block", s.name());
        }
        // a home over Tor makes blocks in its turns as any validator does
        // (W10; the coordinator, 15 Nov)
        if matches!(s, ChainStory::Live | ChainStory::LiveBlocks) {
            assert!(chain.proposes && made > 0, "{}: a home over Tor makes blocks", s.name());
        }
        for o in chain.own_turns.iter().filter(|o| matches!(o.outcome, TurnOutcome::Made | TurnOutcome::Checking)) {
            assert!(
                rows.iter().any(|r| r.slot == o.slot && mine(r.proposer.account.as_deref())),
                "{}: the turn at {}",
                s.name(),
                o.slot
            );
        }
        checked += 1;
    }
    assert!(checked >= 8, "{checked} stories with a day of blocks");
}

#[test]
fn the_page_reads_what_the_fake_answers() {
    let mut all = Map::new();
    all.insert("account".into(), json!(ACCOUNT));
    all.insert("paid".into(), json!(PAID));
    let mut stories = Map::new();
    for s in ChainStory::ALL {
        stories.insert(s.name().into(), story(s));
    }
    all.insert("stories".into(), Value::Object(stories));
    // The TDH days on the live chain, a story each: the days and the chain
    // view under them.
    let (day, now) = moment(ChainStory::Live);
    let mut tdh = Map::new();
    for t in TdhStory::ALL {
        let c = FakeChain::new(ChainStory::Live, day, now, "Mac mini").with_wall_clock(now).with_tdh(t);
        let days: ChainDays = c.chain_days().expect("the days");
        tdh.insert(t.name().into(), json!({ "days": rt(&days), "chain": rt(&c.chain()) }));
    }
    all.insert("tdh".into(), Value::Object(tdh));
    let text = serde_json::to_string_pretty(&Value::Object(all)).expect("JSON") + "\n";
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fakechain.json");
    if std::env::var_os("FAKECHAIN_WRITE").is_some() {
        std::fs::write(&file, &text).expect("writes tools/fakechain.json");
        return;
    }
    let kept = std::fs::read_to_string(&file).unwrap_or_default().replace("\r\n", "\n");
    assert!(
        kept == text,
        "tools/fakechain.json isn't what the fake answers now; write it again with FAKECHAIN_WRITE=1"
    );
}

/// The fake's days carry each award state for the pages to show, every
/// listed day one, with its deadline: recorded, waiting, too late,
/// abstain, settled and not covered.
#[test]
fn the_tdh_stories_carry_each_award_state() {
    use node_api::chain::DayAward;
    let (day, now) = moment(ChainStory::Live);
    let mut seen = std::collections::BTreeSet::new();
    for t in TdhStory::ALL {
        let v = FakeChain::new(ChainStory::Live, day, now, "Mac mini").with_tdh(t).chain_days().unwrap();
        for d in &v.days {
            let a = d.award.as_ref().expect("an award on each listed day");
            assert_eq!((a.by_day, a.earliest_by_ms), DayAward::deadline(d.day), "{t:?}");
            seen.insert(format!("{:?}", a.state));
        }
    }
    let want = ["Abstain", "NotCovered", "Recorded", "Settled", "TooLate", "Waiting"];
    assert_eq!(seen.iter().map(String::as_str).collect::<Vec<_>>(), want);
}

/// Each TDH-day story at the step its name says, on the fake's today; the
/// chain without one, and before the rule version, lists no days.
#[test]
fn the_tdh_stories_reach_their_steps() {
    use node_api::chain::{AttestState, DayStep, OwnState, TDH_AGREE_RULE_VERSION};
    let (day, now) = moment(ChainStory::Live);
    let at = |t: TdhStory| FakeChain::new(ChainStory::Live, day, now, "Mac mini").with_tdh(t);
    let plain = FakeChain::new(ChainStory::Live, day, now, "Mac mini").chain_days().unwrap();
    assert!(!plain.active && plain.days.is_empty() && plain.agree_from_day.is_none());
    let soon = at(TdhStory::Soon);
    let v = soon.chain_days().unwrap();
    assert!(!v.active && v.days.is_empty());
    assert_eq!(v.agree_from_day, Some(day + 2));
    assert_eq!(soon.chain().pending.first().map(|p| (p.rule_version, p.day)), Some((TDH_AGREE_RULE_VERSION, day + 2)));
    assert_eq!(soon.chain().rule_version, 1, "before it, the rules in force");
    for (t, step) in [
        (TdhStory::Waiting, DayStep::Waiting),
        (TdhStory::Sent, DayStep::Computed),
        (TdhStory::Passing, DayStep::Passing),
        (TdhStory::Applied, DayStep::Applied),
        (TdhStory::Final, DayStep::Final),
        (TdhStory::Differs, DayStep::Final),
        (TdhStory::ListsWait, DayStep::Applied),
        (TdhStory::Abstain, DayStep::Final),
        (TdhStory::Late, DayStep::Passing),
    ] {
        let c = at(t);
        assert_eq!(c.chain().rule_version, TDH_AGREE_RULE_VERSION, "{t:?}");
        let v = c.chain_days().unwrap();
        assert!(v.active, "{t:?}");
        let d = v.shown(day).expect("today's day");
        assert_eq!((d.day, d.step()), (day, step), "{t:?}");
        // the days before today applied, newest first
        assert!(v.days.windows(2).all(|w| w[0].day > w[1].day), "{t:?}");
        assert!(v.days[1..].iter().all(|d| d.applied.is_some() && d.final_), "{t:?}");
        assert_eq!(v.next_day, Some(if d.applied.is_some() { day + 1 } else { day }), "{t:?}");
    }
    let d = at(TdhStory::Differs).chain_days().unwrap();
    assert_eq!(d.days[0].own_agrees(), Some(false));
    let l = at(TdhStory::ListsWait).chain_days().unwrap();
    assert_eq!((l.days[0].own.state, l.days[0].attest.state), (OwnState::ListsWait, AttestState::None));
    let late = at(TdhStory::Late).chain_days().unwrap();
    assert_eq!(late.days[0].withholding.len(), 3);
    assert!(late.days[0].tally.as_ref().is_some_and(|t| t.permille() == 580));
}

/// The fake's prove route (src/fake/chain/eth_prove.rs): each reach, an
/// account with its slots, a receipt's log and the refusals, every answer
/// reading back as node-api's `EthProve`.
#[test]
fn the_fake_answers_the_prove_route() {
    use node_api::chain::{EthProve, EthReachVia};
    let (day, now) = moment(ChainStory::Live);
    let c = FakeChain::new(ChainStory::Live, day, now, "Mac mini").with_wall_clock(now);
    let head = 23_456_789u64;
    let ask = |block: Value, prove: Value| {
        let body = json!({ "signer": format!("0x{}", "ab".repeat(20)), "block": block, "prove": prove });
        c.eth_prove(body.to_string().as_bytes())
    };
    let ok = |a: node_api::chain::IdAnswer| -> EthProve {
        assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
        let p: EthProve = serde_json::from_slice(&a.body).expect("an EthProve");
        rt(&p);
        p
    };
    let account = json!({ "account": format!("0x{}02", "11".repeat(19)) });
    let p = ok(ask(json!("head"), account.clone()));
    assert_eq!((p.block.number, p.block.held, p.reach.via), (head, true, EthReachVia::Held));
    assert_eq!(p.steps.len(), 2);
    assert_eq!(p.valid_until, now + 3_600_000);
    assert_eq!(p.nonce_window, 16, "the pool's window, as a real node answers it");
    let code = p.account.as_ref().and_then(|a| a.code.clone()).expect("a delegated wallet's code");
    assert!(code.starts_with("0xef0100"), "{code}");
    let p = ok(ask(json!(head - 2), account.clone()));
    assert_eq!((p.reach.via, p.reach.from), (EthReachVia::Child, head));
    assert_eq!(p.steps.iter().filter(|s| s.op_type == "0x0d01").count(), 2);
    assert_eq!(p.block.timestamp + 24, ok(ask(json!("head"), account.clone())).block.timestamp);
    let slots = json!({ "account": format!("0x{}00", "11".repeat(19)), "slots": [format!("0x{}", "00".repeat(32))] });
    let p = ok(ask(json!(head - 100), slots));
    assert_eq!(p.reach.via, EthReachVia::History);
    assert_eq!(p.steps.len(), 3 + 2 + 1);
    assert_eq!(p.account.as_ref().unwrap().code, None, "a wallet with no code");
    assert_eq!(p.slots.as_ref().map(Vec::len), Some(1));
    assert_eq!(p.fee_total.0, p.steps.iter().map(|s| s.fee.0).sum::<u128>());
    let p = ok(ask(json!(head), json!({ "tx": format!("0x{}", "22".repeat(32)), "log": 1 })));
    assert_eq!(p.records.last().map(|r| r.family.as_str()), Some("EthLog"));
    let e = p.event.as_ref().expect("a log's event");
    assert_eq!(
        (e.tx_hash.clone(), e.tx_index, e.log_index, e.topics.len()),
        (format!("0x{}", "22".repeat(32)), 0x22, 1, 1)
    );
    let code = |a: node_api::chain::IdAnswer| {
        (a.status, serde_json::from_slice::<Value>(&a.body).unwrap()["error"]["code"].clone())
    };
    assert_eq!(code(ask(json!(head + 1), account.clone())), (409, json!("not_final")));
    assert_eq!(code(ask(json!(head - 9_000), account.clone())), (409, json!("not_reachable")));
    // The fake source keeps 4,096 blocks of state: an account's older than
    // that is refused, a log's isn't.
    assert_eq!(p.block.state_oldest, head - 4_096);
    assert_eq!(code(ask(json!(head - 4_097), account.clone())), (409, json!("state_not_held")));
    let p = ok(ask(json!(head - 4_097), json!({ "tx": format!("0x{}", "22".repeat(32)), "log": 1 })));
    assert_eq!(p.reach.via, EthReachVia::History);
    assert!(ok(ask(json!(head - 4_096), account.clone())).steps.len() > 1, "the oldest kept block proves");
    assert_eq!(
        code(ask(json!(head), json!({ "tx": format!("0x{}", "22".repeat(32)), "log": 9 }))),
        (422, json!("bad_request"))
    );
    // Held facts: no steps for them, listed in `held`; all held, no steps at all.
    let held_acct = format!("0x{}4e00", "11".repeat(18));
    let p = ok(ask(json!(head - 100), json!({ "account": held_acct, "slots": [format!("0x{}", "00".repeat(32))] })));
    assert!(p.steps.is_empty(), "every fact held: no steps, no reach");
    assert_eq!(p.held.iter().map(|x| x.family.as_str()).collect::<Vec<_>>(), ["EthAccount", "EthSlot"]);
    assert!(p.held.iter().all(|x| x.expires_ms > now + 3_600_000));
    assert!(p.account.is_some() && p.slots.as_ref().map(Vec::len) == Some(1), "the values still answered");
    let p = ok(ask(json!(head), json!({ "tx": format!("0x4e{}", "22".repeat(31)), "log": 1 })));
    assert!(p.steps.is_empty() && p.held.len() == 1 && p.records.is_empty());
    let p = ok(ask(json!(head - 2), account.clone()));
    assert!(p.held.is_empty() && !p.steps.is_empty(), "nothing held: proved as before");
    let off = FakeChain::new(ChainStory::Off, day, now, "Mac mini");
    assert_eq!(off.eth_prove(b"{}").status, 503);
}
