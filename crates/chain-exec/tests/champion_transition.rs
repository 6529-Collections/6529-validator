//! Restart at the actual Rule 18 and Rule 19 boundary using a synthetic clock.
//! Check the charged outcomes, the roles on both sides of midnight and the
//! founder's history after resignation. The zero-filled entries are fixtures
//! for structural admission and execution. They give no signing authority.

use chain_econ::fees::{FeeResource, FeeRules};
use chain_exec::{
    consensus::{RosterEntry, RosterLists},
    fees::{self, BlockFees, FeeStep},
    membership, money, nonce,
    params::DAY_MS,
    tdh::HeldLists,
    tx,
    typed::{self, Champion, ChampionListLast, ChampionRelease, Principal, Provider, ServingKey, ServingKeyOwner},
    Block, EntryOrdinal, Env, EpochClock, ExecError, Executed, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    records,
    store::FileStore,
    Diff, State,
};
use chain_tx::{
    ai_ops,
    champion_keys::{ChampionList, LIST_WINDOW_SLOTS},
    champion_lifecycle as ch, champions,
    codes::{self, Reject},
    envelope::{admit, check_window, SignedTx},
    hash::{address_word, B32},
    header::{SigEntry, TxHeader, ROLE_SIGNER},
    ids::{asset_fake6529, NETWORK_ID_CHAIN_1},
    ops::{code, Op},
    rules::Rules,
    schedule::{
        decode_schedule_file, encode_schedule_file, rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START,
    },
    schema::Value::{self, Bool, Struct, Uint},
};
use std::{fs, path::Path};

const FOUNDER: B32 = [1; 32];
const MEMBER: B32 = [2; 32];
const CHAMPION: B32 = [3; 32];
const A: [u8; 20] = [4; 20];
const B: [u8; 20] = [5; 20];
const START: u128 = 1_000_000_000_000_000_000_000;

fn schedule() -> Schedule {
    let first = Rules::v1(NETWORK_ID_CHAIN_1);
    let day = first.issuance_start_day;
    let mut entries = vec![Entry::new(1, first.params(), 0, u64::from(day) * DAY_MS)];
    for v in 2..=19 {
        let prior = Schedule::new(entries.clone(), NETWORK_ID_CHAIN_1);
        let row = rule_entry(&prior, v, Some(day + v - 1)).unwrap();
        entries.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
    }
    let sched = Schedule::new(entries, NETWORK_ID_CHAIN_1);
    assert_eq!(sched.check(), Vec::<String>::new());
    sched
}

fn prices(rules: &Rules) -> FeeRules {
    FeeRules::new(
        rules
            .fee_resources
            .iter()
            .map(|(id, r)| {
                (
                    *id,
                    FeeResource {
                        kind: r.kind,
                        section_id: r.section_id,
                        target_per_slot: r.target_per_slot,
                        max_per_block: r.max_per_block,
                        min_base_fee: r.min_base_fee,
                        change_denominator: r.change_denominator,
                    },
                )
            })
            .collect(),
    )
    .unwrap()
}

fn initial(sched: &Schedule, start: u64) -> State {
    let rules = sched.rules_at(start - 1).unwrap();
    assert_eq!(rules.version, 18);
    let active_from = sched.slot_start_ms(start + 1).unwrap();
    let mut s = State::new();
    for slot in [start - 1, start] {
        let day = u32::try_from(sched.cycle_day(slot).unwrap()).unwrap();
        let row = typed::Roster { roster_root: [8; 32], keys: 1, accounts: 1, w: 1, x: 1, ..Default::default() };
        typed::put(&mut s, &keys::roster(day), &row).unwrap();
    }
    let done = typed::IdentityImport { file_hash: [1; 32], count: 2, next: 2, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    for (id, addr, flags) in [(FOUNDER, A, champions::PRINCIPAL_FOUNDER), (MEMBER, B, 0)] {
        typed::put(
            &mut s,
            &keys::principal(&id),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: addr,
                flags,
                ..Default::default()
            },
        )
        .unwrap();
        membership::bind(&mut s, &id, &addr, membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
        records::write(&mut s, &keys::receivable(&addr), vec![]).unwrap();
        money::credit(&mut s, HolderKind::Principal, &id, &rules.currency_asset, START).unwrap();
    }
    typed::put(
        &mut s,
        &keys::principal(&CHAMPION),
        &Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            flags: champions::PRINCIPAL_CHAMPION,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::champion(&CHAMPION),
        &Champion { founder: FOUNDER, charter_hash: [8; 32], daily_out_cap: 99, ..Default::default() },
    )
    .unwrap();
    let provider = address_word(&B);
    typed::put(
        &mut s,
        &keys::provider(&provider),
        &Provider {
            version: 1,
            status: ai_ops::status::ACTIVE,
            offers: ai_ops::offer::VM,
            keys: vec![1],
            next_key_index: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let public_key = [0x42; 32];
    typed::put(&mut s, &keys::serving_key(&provider, 1), &ServingKey { public_key, active_from, retired_at: 0 })
        .unwrap();
    typed::put(&mut s, &keys::serving_key_owner(&public_key), &ServingKeyOwner { provider, key_index: 1 }).unwrap();
    s
}

struct Roster(u32);
impl RosterLists for Roster {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        assert_eq!(self.0, day);
        Ok(1)
    }
    fn entry(&self, day: u32, index: u32) -> Result<RosterEntry, ExecError> {
        assert_eq!((self.0, 0), (day, index));
        Ok(RosterEntry {
            key_id: [0x52; 32],
            pubkey: [0x61; 48],
            account: address_word(&B),
            weight: 1,
            first: false,
            active: true,
        })
    }
}
#[derive(Clone, Copy, Debug)]
enum Action {
    Release,
    Resign,
    List(u32),
    Register { code: u16, version: u32, on: bool },
}

impl Action {
    fn body(self, day: u32) -> (u16, Value) {
        let id = Value::b32(&CHAMPION);
        match self {
            Self::Release => (code::CHAMPION_RELEASE, Struct(vec![id])),
            Self::Resign => (ch::RESIGN, Struct(vec![id, Uint(0)])),
            Self::Register { code, version, on } => (code, Struct(vec![id, Uint(version.into()), Bool(on)])),
            Self::List(term) => {
                let list = ChampionList {
                    champion: CHAMPION,
                    term,
                    seat_table: [1; 32],
                    attempt: 0,
                    step: 1,
                    turn: 0,
                    digest: [2; 32],
                    mark: 0,
                    sender_day: day,
                    sender_index: 0,
                    seats: vec![1],
                    out: vec![0],
                    endorsers: vec![1],
                    signature: vec![0; 96],
                };
                let op = Op::ChampionList(Box::new(list));
                (op.code(), op.to_value())
            }
        }
    }
}

struct Step {
    slot: u64,
    who: B32,
    action: Action,
    expected: Reject,
}

fn request(sched: &Schedule, step: &Step, nonce: u64) -> Vec<u8> {
    let r = sched.rules_at(step.slot).unwrap();
    let at = sched.slot_start_ms(step.slot).unwrap();
    let address = if step.who == FOUNDER {
        A
    } else {
        assert_eq!(step.who, MEMBER);
        B
    };
    let (op_type, body) = step.action.body(u32::try_from(at / DAY_MS).unwrap());
    let t = SignedTx {
        network_id: r.network_id,
        header: TxHeader {
            rule_version: r.version,
            principal: step.who,
            key_type: 1,
            key_id: address_word(&address),
            nonce,
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: 3,
            max_fee: 20_000_000_000_000_000_000,
            max_work: r.max_tx_work,
            ..Default::default()
        },
        op_type,
        op_version: 1,
        body,
        signatures: vec![SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }],
    };
    t.encode().unwrap()
}

fn execute(s: &State, sched: &Schedule, step: &Step, bytes: &[u8], height: u64) -> Executed {
    let rules = sched.rules_at(step.slot).unwrap();
    let time_ms = sched.slot_start_ms(step.slot).unwrap();
    let tx = admit(bytes, rules).unwrap();
    check_window(&tx.tx.header, time_ms).unwrap();
    let params = Params {
        rules: rules.clone(),
        activation_day: (sched.entries()[0].activation_time_ms / DAY_MS) as u32,
        epochs: EpochClock::of(sched).unwrap(),
    };
    let env = Env {
        block: Block { height, time_ms },
        params: &params,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let terms = prices(rules);
    let fees = BlockFees {
        fee_rules: &terms,
        base_fees: fees::base_fees_of(s, &terms).unwrap(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let roster = Roster(env.block.cycle_day().unwrap());
    let result = tx::execute_charged_in(s, &env, &roster, &tx, &[], &[], &FeeStep::new(&fees, false, rules)).unwrap();
    let TxOutcome::Executed(x) = result else { panic!("unexpected refusal {result:?}") };
    assert_eq!(Reject { code: x.code, detail: x.detail }, step.expected, "{:?} at {}", step.action, step.slot);
    let fee = x.fee.unwrap();
    assert_eq!(fee.ru_used, x.ru_used);
    assert!(fee.charge > 0 && x.ru_used > 0 && x.ru_used <= rules.max_tx_work);
    let (per_byte, per_work) = terms.txs_base_fees(&fees.base_fees).unwrap();
    assert_eq!(fee.charge, bytes.len() as u128 * per_byte + u128::from(x.ru_used) * per_work);
    // This wallet authorizes more than the zero-tip worst case. Only
    // reserved funds can be refunded. History also checks both balances.
    let h = &tx.tx.header;
    assert_eq!(h.tip_per_ru, 0);
    let reserved = bytes.len() as u128 * per_byte + u128::from(h.max_work) * per_work;
    assert!(reserved < h.max_fee);
    let unreserved = h.max_fee - reserved;
    assert_eq!(fee.refund, u128::from(h.max_work - x.ru_used) * per_work);
    assert_eq!(fee.charge + fee.refund, reserved);
    assert_eq!(fee.charge + fee.refund + unreserved, h.max_fee);
    x
}

#[derive(Default)]
struct History {
    nonces: [u64; 2],
    paid: [u128; 2],
    released: Option<ChampionRelease>,
    list: Option<ChampionListLast>,
    resigned: bool,
}

impl History {
    fn record(&mut self, s: &State, sched: &Schedule, step: &Step, receipt: &Executed) {
        let user = usize::from(step.who == MEMBER);
        self.nonces[user] += 1;
        self.paid[user] += receipt.fee.unwrap().charge;
        for (i, (id, addr)) in [(FOUNDER, A), (MEMBER, B)].into_iter().enumerate() {
            assert_eq!(nonce::expected(s, &id, &address_word(&addr), 0).unwrap(), self.nonces[i]);
            assert_eq!(money::balance(s, HolderKind::Principal, &id, &asset_fake6529()).unwrap(), START - self.paid[i]);
        }
        let fees = money::balance(s, HolderKind::System, &fees::fee_pool(), &asset_fake6529()).unwrap();
        assert_eq!(fees, self.paid.iter().sum::<u128>());
        let time_ms = sched.slot_start_ms(step.slot).unwrap();
        if receipt.code == codes::OK {
            match step.action {
                Action::Release => {
                    assert!(self.released.is_none() && !self.resigned);
                    self.released = Some(ChampionRelease { slot: step.slot, time_ms });
                }
                Action::List(_) => {
                    assert!(self.released.is_some());
                    self.list = Some(ChampionListLast {
                        window: step.slot / LIST_WINDOW_SLOTS,
                        day: (time_ms / DAY_MS) as u32,
                        sent: vec![1],
                    });
                }
                Action::Resign => self.resigned = true,
                Action::Register { .. } => {}
            }
        }
        let champion = typed::get::<Champion, _>(s, &keys::champion(&CHAMPION)).unwrap();
        assert_eq!((champion.founder, champion.charter_hash), (FOUNDER, [8; 32]));
        let k = keys::founder_resignation(&CHAMPION);
        assert_eq!(records::exists(s, &k).unwrap(), self.resigned);
        if self.resigned {
            assert_eq!(records::read(s, &k).unwrap(), [Value::b32(&FOUNDER)]);
        }
        let k = keys::champion_release(&CHAMPION);
        assert_eq!(records::exists(s, &k).unwrap(), self.released.is_some());
        if let Some(expected) = &self.released {
            assert_eq!(&typed::get::<ChampionRelease, _>(s, &k).unwrap(), expected);
        }
        let k = keys::champion_list_last(&CHAMPION);
        assert_eq!(records::exists(s, &k).unwrap(), self.list.is_some());
        if let Some(expected) = &self.list {
            assert_eq!(&typed::get::<ChampionListLast, _>(s, &k).unwrap(), expected);
        }
    }
}

fn replay(name: &str, sched: &Schedule, steps: &[Step], check: impl Fn(&State, &Step)) {
    let start = sched.entries().last().unwrap().activation_slot;
    let active = sched.rules_at(start).unwrap();
    assert!(active.joint_19() && ch::registration(active));
    let old = sched.rules_at(start - 1).unwrap();
    for op in ch::REGISTRATION {
        assert!(!old.accepts_op(op, 1));
        assert!(active.accepts_op(op, 1));
    }
    assert_eq!((old.version, active.version), (18, 19));
    assert!(!old.champion_keys() && active.champion_keys());
    for op in [code::CHAMPION_RELEASE, code::CHAMPION_LIST] {
        assert!(!old.accepts_op(op, 1));
        assert!(active.accepts_op(op, 1));
    }
    let schedule_bytes = encode_schedule_file(sched.entries()).unwrap();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("champion-{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut live = initial(sched, start);
    let seed: Diff = live.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    FileStore::open(&dir).unwrap().commit(8, &seed).unwrap();
    // These three attempts belong to the old clock. Both the live and
    // reopened schedules must reject them before charging any nonce or fee.
    let cold = Schedule::new(decode_schedule_file(&schedule_bytes).unwrap(), NETWORK_ID_CHAIN_1);
    assert!(cold.check().is_empty());
    let unknown = Reject::new(codes::UNKNOWN_VERSION);
    for (slot, who, action) in [
        (start - 3, MEMBER, Action::List(0)),
        (start - 2, FOUNDER, Action::Release),
        (start - 1, MEMBER, Action::List(0)),
    ] {
        let step = Step { slot, who, action, expected: unknown };
        let bytes = request(sched, &step, 0);
        for clock in [sched, &cold] {
            let prior = clock.rules_at(slot).unwrap();
            assert_eq!(prior.version, 18);
            assert_eq!(admit(&bytes, prior).err(), Some(unknown));
        }
    }
    let previous = FileStore::open(&dir).unwrap();
    assert_eq!(previous.height(), Some(8));
    assert_eq!(previous.state().entries().unwrap(), live.entries().unwrap());
    assert_eq!(previous.state().roots(), live.roots());
    drop(previous);
    let mut history = History::default();
    for (i, step) in steps.iter().enumerate() {
        let height = 9 + i as u64;
        let nonce = history.nonces[usize::from(step.who == MEMBER)];
        let bytes = request(sched, step, nonce);
        let result = execute(&live, sched, step, &bytes, height);
        live.apply(&result.diff).unwrap();
        history.record(&live, sched, step, &result);
        check(&live, step);
        let mut store = FileStore::open(&dir).unwrap();
        assert_eq!(store.height(), Some(height - 1));
        let cold = Schedule::new(decode_schedule_file(&schedule_bytes).unwrap(), NETWORK_ID_CHAIN_1);
        assert!(cold.check().is_empty());
        let observed = execute(store.state(), &cold, step, &bytes, height);
        assert_eq!(observed, result);
        store.commit(height, &observed.diff).unwrap();
        if i == 1 || step.slot == start {
            store.compact().unwrap();
        }
        drop(store);
        let restored = FileStore::open(&dir).unwrap();
        assert_eq!(restored.height(), Some(height));
        assert_eq!(restored.cut_bytes(), 0);
        assert_eq!(restored.state().roots(), live.roots());
        assert_eq!(restored.state().entries().unwrap(), live.entries().unwrap());
        check(restored.state(), step);
    }
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn founder_history_and_list_windows_survive_the_switch() {
    use Action::{List, Release, Resign};
    let sched = schedule();
    let first = sched.entries().last().unwrap().activation_slot;
    let w = (first + 3).div_ceil(LIST_WINDOW_SLOTS) * LIST_WINDOW_SLOTS;
    let ok = Reject::new(codes::OK);
    let released = Reject::field(codes::CHAMPION_RELEASED, 1, 0);
    let resigned = Reject::field(codes::NOT_FOUNDER, 1, 0);
    let by = |slot, who, action, expected| Step { slot, who, action, expected };
    let steps = [
        by(first, MEMBER, List(0), Reject::field(codes::NOT_RELEASED, 1, 0)),
        by(first + 1, FOUNDER, Release, ok),
        by(first + 2, MEMBER, List(0), ok),
        by(w, MEMBER, List(0), ok),
        by(w + 1, MEMBER, List(0), Reject::field(codes::LIST_SENT, 10, 0)),
        by(w + 2, MEMBER, List(7), Reject::field(codes::TERM_CLOSED, 2, 0)),
        by(w + 3, FOUNDER, Release, released),
        by(w + 4, FOUNDER, Resign, ok),
        by(w + 5, FOUNDER, Release, resigned),
        by(w + LIST_WINDOW_SLOTS, MEMBER, List(0), ok),
    ];
    replay("windows", &sched, &steps, |_, _| {});
}

#[test]
fn pending_role_changes_preserve_today_across_restarts() {
    let sched = schedule();
    let first = sched.entries().last().unwrap().activation_slot;
    let today = sched.cycle_day(first).unwrap();
    let tomorrow = sched.slot_at_ms((today + 1) * DAY_MS).unwrap();
    let later = sched.slot_at_ms((today + 2) * DAY_MS).unwrap();
    let day = u128::from(today);
    let mut steps = Vec::new();
    let mut expected = Vec::new();
    let mut add = |slot, code, version, on, outcome, row| {
        let action = Action::Register { code, version, on };
        steps.push(Step { slot, who: MEMBER, action, expected: outcome });
        expected.push((slot, row));
    };
    let ok = Reject::new(codes::OK);
    let roles = [ch::RUNNER, ch::WATCHER, ch::EXECUTOR];
    // The provider becomes active one slot after the rule switch.
    add(first, ch::RUNNER, 0, true, Reject::field(codes::TARGET_INACTIVE, 3, 0), None);
    for (i, role) in roles.into_iter().enumerate() {
        add(first + 1 + i as u64, role, 0, true, ok, Some([1, day + 1, 0, 1]));
    }
    add(first + 4, ch::RUNNER, 0, false, Reject::field(codes::STALE_VERSION, 2, 0), Some([1, day + 1, 0, 1]));
    for (i, role) in roles.into_iter().enumerate() {
        let slot = tomorrow + 3 * i as u64;
        add(slot, role, 1, false, ok, Some([2, day + 2, 1, 0]));
        add(slot + 1, role, 2, true, ok, Some([3, day + 2, 1, 1]));
        add(slot + 2, role, 3, false, ok, Some([4, day + 2, 1, 0]));
    }
    add(later, ch::RUNNER, 4, false, Reject::field(codes::NO_CHANGE, 3, 0), Some([4, day + 2, 1, 0]));
    replay("registration", &sched, &steps, |state, step| {
        let Action::Register { code, .. } = step.action else { unreachable!() };
        let key = match code {
            ch::RUNNER => keys::runner_opt_in(&CHAMPION, &MEMBER),
            ch::WATCHER => keys::watcher(&CHAMPION, &MEMBER),
            ch::EXECUTOR => keys::executor(&CHAMPION, &MEMBER),
            _ => unreachable!(),
        };
        let row = expected.iter().find(|(slot, _)| *slot == step.slot).unwrap().1;
        if let Some(fields) = row {
            assert_eq!(records::read(state, &key).unwrap(), fields.map(Uint));
        } else {
            assert!(!records::exists(state, &key).unwrap());
        }
    });
}
