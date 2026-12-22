//! CHAIN-SPEC 5.5 and 5.8's handlers log (`vectors.json` section "5",
//! `handlers`), as chain-tx pins the spec's vectors: one app tree through
//! IDENTITY_CREATE, CAPABILITY_GRANT, the envelope's Nonce write,
//! NONCE_SKIP, RATING_SET, CAPABILITY_REVOKE, HANDLE_CLAIM and
//! BALANCE_TRANSFER, and the queue's NAMESPACE_CLEANUP, GRANT_END and
//! HANDLE_COOLDOWN_END, with the app root and record count after every
//! step.
//!
//! - Each handler runs under 5.4's meter as the vectors count it: one
//!   secp256k1 signature and no envelope state. A step that shows the
//!   meter shows its opWork, the handler's new state bytes (0 after a
//!   failure) and `ruUsed`.
//! - A step's `setRecords` are written before it runs, as the reference
//!   writes them outside the handlers.
//! - The reference hands its handlers day N's list directly and keeps no
//!   TdhDay record. Execution reads the day through `TdhDay[N]`, so while
//!   `Meta` names day N the replay holds a TdhDay record for each step and
//!   takes it out after, and answers every list read from the vector's
//!   `dayList` whatever the root (`Day`). Two steps read a day where P's
//!   cluster has an identityTDH of 20, as the reference's do.
//! - The queue's results are compared by the items run, and by the root.
//! - draft A's `handlerCodes` log runs the same way: the handler failures
//!   5.5's detail list names, each with its code and detail, opWork and
//!   ruUsed, over one app tree.

mod common;

use std::cell::RefCell;

use chain_exec::handlers::{self, Cx};
use chain_exec::meter::{Meter, Metered};
use chain_exec::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use chain_exec::typed::{self, Capability, Meta, TdhDay};
use chain_exec::{items, nonce, work, Block, Env, ExecError, Fail, Params, Signer};
use chain_state::keys;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::codes::Reject;
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{
    budget, BalanceTransfer, BudgetLimit, CapabilityGrant, CapabilityRevoke, HandleClaim, IdentityCreate, NonceSkip,
    Op, ProfileReplace, RatingSet,
};
use serde_json::{json, Value as Json};

const DAY: u64 = 86_400_000;
/// The reference's NOW (the moreTx transactions' notBefore plus a minute).
const NOW: u64 = 1_794_445_260_000;
const SIG_WORK: u64 = 90_000;
const RU_PER_BYTE: u64 = 50;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v["5"]["handlers"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap()
}

fn txid(label: &str) -> B32 {
    keccak256(format!("P61 handler tx {label}").as_bytes())
}

/// Day N's list, answered whatever the root asked under.
struct Day {
    leaves: RefCell<Vec<TdhLeaf>>,
}

impl TdhInputs for Day {
    fn leaf(&self, _: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().find(|l| l.wallet == *a).copied())
    }

    fn cluster(&self, _: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().filter(|l| l.cid == *cid).copied().collect())
    }

    fn change(&self, _: &DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }

    fn paired(&self, _: &DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }

    fn actor(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }

    fn leaf_under(&self, _: u32, _: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().find(|l| l.wallet == *a).copied())
    }
}

fn refused(f: Fail) -> Json {
    match f {
        Fail::Rule(r) => json!({"refused": format!("0x{:04X}", r.code), "detail": r.detail}),
        Fail::Stop(e) => panic!("the block stops: {e}"),
    }
}

/// Who signs a step's transaction.
enum By {
    /// A wallet before its identity: principal zero.
    Pre([u8; 20]),
    /// A wallet of a principal.
    Wallet(B32, [u8; 20]),
    /// A session key of P under its grant.
    Key(B32, B32, B32),
}

struct Run {
    s: State,
    day: Day,
    day_n: u32,
    params: Params,
    log: Vec<Json>,
    at: usize,
    /// The meter of the run under way.
    meter: RefCell<Meter>,
    /// The step's `maxWork`, with the envelope's worst state counted
    /// first; none for the steps that run with no limit and no envelope.
    max_work: Option<u64>,
    /// The records the steps read, each left out of a witness once.
    reads: usize,
}

/// A step's result or refusal and its writes.
type Did = (Result<Json, Reject>, Diff);

impl Run {
    /// A fresh meter for a step. With `max_work` it holds that limit and
    /// the envelope's worst state, 236 bytes: a first Nonce record and a
    /// Receivable (5.4).
    fn fresh_meter(&self) {
        let m = Meter::new(self.max_work.unwrap_or(u64::MAX), SIG_WORK, RU_PER_BYTE);
        if self.max_work.is_some() {
            m.envelope(chain_exec::tx::ENVELOPE_STATE_BYTES).unwrap();
        }
        *self.meter.borrow_mut() = m;
    }

    /// `f`'s outcome, 0x1009 once a write has passed the meter's `maxWork`
    /// (5.4: a write can't return the failure, so the meter keeps it).
    fn metered(&self, out: Result<Json, Fail>) -> Result<Json, Fail> {
        if self.meter.borrow().out_of_work() {
            return Err(Fail::Rule(Reject::new(chain_tx::codes::WORK_EXHAUSTED)));
        }
        out
    }

    /// The next step: its setRecords, then `f` in a metered overlay whose
    /// writes stay on success; the result when `f` gives one, the meter,
    /// the root and the record count must be the vector's.
    fn step(&mut self, name: &str, f: impl Fn(&mut dyn StateWrite, &Run) -> Result<Json, Fail>) {
        let e = self.log[self.at].clone();
        self.at += 1;
        let step = e["step"].as_str().unwrap().to_string();
        assert!(step.starts_with(name), "step {}: {step:?}, not {name:?}", self.at);
        for r in e.get("setRecords").and_then(Json::as_array).into_iter().flatten() {
            let k = bytes(&r["stateKey"]);
            match r["valueBytes"].as_str() {
                Some(v) => self.s.set(&k, unhex(v).unwrap()).unwrap(),
                None => self.s.delete(&k).unwrap(),
            }
        }
        // TdhDay[N], while Meta names day N.
        let dk = keys::tdh_day(self.day_n);
        let current = typed::get::<Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current == self.day_n;
        if current {
            typed::put(&mut self.s, &dk, &TdhDay { wallet_count: 1, ..TdhDay::default() }).unwrap();
        }
        self.reads += self.leave_one_out(&step, &f);
        self.fresh_meter();
        let mut o = Overlay::new(&self.s);
        let out = f(&mut Metered::new(&mut o, &self.s, &self.meter.borrow()), self);
        let out = self.metered(out);
        let (got, passed) = match out {
            Ok(r) => {
                let d = o.into_diff();
                assert!(!d.contains_key(&dk), "{step}: no handler writes TdhDay");
                self.s.apply(&d).unwrap();
                (r, true)
            }
            Err(fail) => (refused(fail), false),
        };
        if current {
            self.s.delete(&dk).unwrap();
        }
        if !got.is_null() {
            assert_eq!(got, e["result"], "{step}");
        }
        if let Some(max) = e.get("maxWork") {
            // Out of work: ruUsed is maxWork.
            assert!(self.meter.borrow().out_of_work(), "{step}: out of work");
            assert_eq!((Some(u(max)), e["ruUsed"].clone()), (self.max_work, e["maxWork"].clone()), "{step}");
        } else if let Some(ru) = e.get("ruUsed") {
            let m = self.meter.borrow();
            let (op, bytes) = (m.op_work(), if passed { m.state_bytes() } else { 0 });
            assert_eq!(e["opWork"].as_u64(), Some(op), "{step}: opWork");
            assert_eq!(e["stateBytes"].as_u64(), Some(bytes), "{step}: state bytes");
            assert_eq!(u(ru), op + SIG_WORK + RU_PER_BYTE * bytes, "{step}: ruUsed");
        }
        assert_eq!(hex(&self.s.roots().0), e["appStateRoot"].as_str().unwrap(), "{step}: app root");
        assert_eq!(self.s.len().0, u(&e["n"]), "{step}: records");
    }

    /// `f` on `view` in an overlay under a fresh meter: what it did, or the
    /// error that stops the block.
    fn exec(
        &self,
        view: &dyn StateView,
        f: &impl Fn(&mut dyn StateWrite, &Run) -> Result<Json, Fail>,
    ) -> Result<Did, ExecError> {
        self.fresh_meter();
        let mut o = Overlay::new(view);
        let out = f(&mut Metered::new(&mut o, view, &self.meter.borrow()), self);
        match self.metered(out) {
            Ok(r) => Ok((Ok(r), o.into_diff())),
            Err(Fail::Rule(r)) => Ok((Err(r), Diff::new())),
            Err(Fail::Stop(e)) => Err(e),
        }
    }

    /// The step on a witness of what it read and wrote does the same; and
    /// without one record it read, it stops the block, never does
    /// something else (`common::leave_one_out`). Returns how many records
    /// it read.
    fn leave_one_out(&self, step: &str, f: &impl Fn(&mut dyn StateWrite, &Run) -> Result<Json, Fail>) -> usize {
        let rec = Recorder::new(&self.s);
        let did = self.exec(&rec, f).unwrap_or_else(|e| panic!("{step}: the block stops: {e}"));
        let read = rec.keys();
        let mut touched = read.clone();
        touched.extend(did.1.keys().cloned());
        assert_eq!(self.exec(&self.s.witness(&touched), f), Ok(did.clone()), "{step}: its witness");
        common::leave_one_out(&self.s, &read, &touched, &did, step, |wit| self.exec(wit, f).ok());
        read.len()
    }

    /// `op` by `by` at `t` in block `height`, its base opWork added first,
    /// as a transaction `tx`.
    fn tx(&self, s: &mut dyn StateWrite, by: &By, op: &Op, t: u64, height: u64, tx: B32) -> Result<(), Fail> {
        let (h, signer) = match *by {
            By::Pre(a) => (
                TxHeader { key_type: 1, key_id: address_word(&a), ..TxHeader::default() },
                Signer::PreIdentity { address: a },
            ),
            By::Wallet(p, a) => (
                TxHeader { principal: p, key_type: 1, key_id: address_word(&a), ..TxHeader::default() },
                Signer::Wallet { address: a },
            ),
            By::Key(p, key, grant) => {
                let g = typed::get::<Capability, _>(&*s, &keys::capability(&grant))?;
                (
                    TxHeader { principal: p, key_type: 2, key_id: key, auth_ref: grant, ..TxHeader::default() },
                    Signer::SessionKey { key_id: key, grant_id: grant, grant: Box::new(g) },
                )
            }
        };
        let block = Block { height, time_ms: t };
        let meter = self.meter.borrow();
        let cx = Cx {
            header: &h,
            tx_id: &tx,
            signer: &signer,
            block: &block,
            params: &self.params,
            tdh: &self.day,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        meter.add(work::base_op_work_in(op.code(), &self.params.rules).unwrap())?;
        handlers::run(s, &cx, op)
    }

    /// The queue's run at `t`: the items it ran, as (bucket, seq), and the
    /// RU it took from the system budget.
    fn queue(&self, s: &mut dyn StateWrite, t: u64) -> Result<Json, Fail> {
        let env = Env {
            block: Block { height: 1, time_ms: t },
            params: &self.params,
            tdh: &self.day,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let run = items::run_queue(s, &env, 1_024, 1_000_000).map_err(Fail::Stop)?;
        Ok(json!({"ran": run.ran.iter().map(|(b, q)| json!([b, q])).collect::<Vec<_>>(), "ru": run.work}))
    }
}

/// A queue step's items, as (bucket, seq), and the run's RU:
/// each item's RU is its kind's price (`items::item_cost`), and the run's
/// their sum.
fn queue_ran(e: &Json) -> Json {
    let r = &e["result"];
    let mut total = 0;
    for x in r["items"].as_array().unwrap() {
        let kind = u16::from_str_radix(x["kind"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let it = chain_state::queue::Item { kind, due_time: 0, object_ref: [0; 32], data: vec![] };
        assert_eq!(items::item_cost(&it), u(&x["ru"]), "{}: the item's RU", e["step"]);
        total += u(&x["ru"]);
    }
    assert_eq!(total, u(&r["ru"]), "{}: the run's RU", e["step"]);
    json!({
        "ran": r["items"].as_array().unwrap().iter().map(|x| json!([x["bucket"], x["seq"]])).collect::<Vec<_>>(),
        "ru": r["ru"],
    })
}

#[test]
fn the_handlers_log() {
    let v = vectors();
    let log = v["log"].as_array().unwrap();
    assert_eq!(log.len(), 49, "the initial records and 48 steps");
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    let day_n = u(&v["dayN"]) as u32;
    let leaves: Vec<TdhLeaf> = v["dayList"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| TdhLeaf {
            wallet: bytes(&l["wallet"]).try_into().unwrap(),
            cid: b32(&l["cid"]),
            identity_tdh: u(&l["identityTDH"]),
            wallet_tdh: u(&l["walletTDH"]),
            wallet_count: u(&l["walletCount"]) as u8,
        })
        .collect();
    let mut r = Run {
        s,
        day: Day { leaves: RefCell::new(leaves.clone()) },
        day_n,
        params: Params::with_later_ops(),
        log: log[1..].to_vec(),
        at: 0,
        meter: RefCell::new(Meter::unlimited()),
        max_work: None,
        reads: 0,
    };
    let w = |l: &str| -> [u8; 20] { bytes(&v["wallets"][l]).try_into().unwrap() };
    let pr = |l: &str| b32(&v["principals"][l]);
    let (p, qb, qc, qd, sa) = (pr("P"), pr("QB"), pr("QC"), pr("QD"), pr("shared"));
    assert_eq!(p, ids::object_id(&txid("create A"), 0, ids::kind::PRINCIPAL));
    let s_key = b32(&v["sessionKey"]["keyId"]);
    let s_pub = bytes(&v["sessionKey"]["publicKey"]);
    let (gs, gk) = (b32(&v["grants"]["S"]), b32(&v["grants"]["K"]));
    let k_word = address_word(&w("K"));
    let cat = b32(&v["category"]);
    let by_a = By::Wallet(p, w("A"));

    // IDENTITY_CREATE.
    let create = |r: &Run, s: &mut dyn StateWrite, who: &str, label: &str, handle: &str| -> Result<Json, Fail> {
        let op =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: handle.into(), profile_doc_cid: vec![] });
        r.tx(s, &By::Pre(w(who)), &op, NOW, 1, txid(label))?;
        Ok(json!(hex(&ids::object_id(&txid(label), 0, ids::kind::PRINCIPAL))))
    };
    r.step("IDENTITY_CREATE by A while no TDH day has been applied", |s, r| create(r, s, "A", "create A", "alpha"));
    r.step("TDH day N applied; IDENTITY_CREATE by A with handle alpha", |s, r| create(r, s, "A", "create A", "alpha"));
    r.step("IDENTITY_CREATE by A2, bound to P", |s, r| create(r, s, "A2", "create A2", ""));
    for x in ["B", "C", "D"] {
        r.step(&format!("IDENTITY_CREATE by {x}, a cluster of one"), |s, r| {
            create(r, s, x, &format!("create {x}"), "")
        });
    }
    assert_eq!(
        (qb, qc, qd),
        (
            ids::object_id(&txid("create B"), 0, ids::kind::PRINCIPAL),
            ids::object_id(&txid("create C"), 0, ids::kind::PRINCIPAL),
            ids::object_id(&txid("create D"), 0, ids::kind::PRINCIPAL),
        )
    );

    // CAPABILITY_GRANT.
    let budgets = vec![
        BudgetLimit { kind: budget::FEE, asset_id: ids::asset_fake6529(), limit: 10u128.pow(18) },
        BudgetLimit { kind: budget::REP, asset_id: ZERO32, limit: 100 },
    ];
    let grant = |r: &Run, s: &mut dyn StateWrite, label: &str, kind: u8, key: B32, public: &[u8], days: u64| {
        let op = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: 1,
            grantee: key,
            grantee_key_type: kind,
            grantee_public_key: public.to_vec(),
            ops: vec![0x0102, 0x0701],
            flags: 0,
            scopes: vec![],
            budgets: budgets.clone(),
            not_before: 0,
            expires_at: NOW + days * DAY,
            accept_mode: 1,
        });
        r.tx(s, &by_a, &op, NOW, 1, txid(label))?;
        Ok(json!(hex(&ids::object_id(&txid(label), 0, ids::kind::CAPABILITY))))
    };
    let a2 = address_word(&w("A2"));
    r.step("CAPABILITY_GRANT by P of a keyType-1 key whose address is A2", |s, r| {
        grant(r, s, "grant A2", 1, a2, &[], 90)
    });
    r.step("CAPABILITY_GRANT by P of the Ed25519 session key S", |s, r| grant(r, s, "grant S", 2, s_key, &s_pub, 90));
    r.step("CAPABILITY_GRANT by P of a keyType-1 key K", |s, r| grant(r, s, "grant K", 1, k_word, &[], 10));
    assert_eq!(
        (gs, gk),
        (
            ids::object_id(&txid("grant S"), 0, ids::kind::CAPABILITY),
            ids::object_id(&txid("grant K"), 0, ids::kind::CAPABILITY),
        )
    );

    // The envelope's Nonce write, and NONCE_SKIP: lanesUsed.
    r.step("S signs a transaction on lane 1", |s, _| {
        nonce::consume_in(s, &p, &s_key, 1, 0).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    r.step("NONCE_SKIP by wallet A of S's lane 3 to 5", |s, r| {
        r.tx(s, &by_a, &Op::NonceSkip(NonceSkip { key_id: s_key, lane: 3, new_next: 5 }), NOW, 1, txid("skip"))?;
        Ok(json!({"next": 5}))
    });
    r.step("K signs on lane 0", |s, _| {
        nonce::consume_in(s, &p, &k_word, 0, 0).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    k_signs_its_next_transaction(&r, p, gk, &w("A"));

    // RATING_SET.
    let rs = |r: &Run,
              s: &mut dyn StateWrite,
              by: &By,
              target: B32,
              value: i64,
              prior: u64,
              h: u64,
              matter: u8,
              name: &str| {
        let op = Op::RatingSet(RatingSet {
            matter,
            target_kind: 1,
            target,
            category: if matter == 1 { cat } else { ZERO32 },
            category_name: name.into(),
            value,
            prior_version: prior,
        });
        r.tx(s, by, &op, NOW, h, txid("rate")).map(|()| Json::Null)
    };
    let by_s = By::Key(p, s_key, gs);
    r.step("RATING_SET by S of QB, REP +40", |s, r| rs(r, s, &by_s, qb, 40, 0, 11, 1, "Example Category"));
    r.step("RATING_SET by wallet A of QB, +40 again", |s, r| rs(r, s, &by_a, qb, 40, 11, 12, 1, ""));
    r.step("RATING_SET by wallet A of QB to +30", |s, r| rs(r, s, &by_a, qb, 30, 11, 13, 1, ""));
    r.step("RATING_SET by S to +100", |s, r| rs(r, s, &by_s, qb, 100, 13, 14, 1, ""));
    r.step("while a reduction of P's REP ratings is under way", |s, r| rs(r, s, &by_a, qb, 20, 99, 15, 1, ""));
    // A day where P's cluster has an identityTDH of 20.
    let a_cid = leaves.iter().find(|l| l.wallet == w("A")).unwrap().cid;
    let low = |l: &TdhLeaf| if l.cid == a_cid { TdhLeaf { identity_tdh: u(&v["lowIdentityTDH"]), ..*l } } else { *l };
    *r.day.leaves.borrow_mut() = leaves.iter().map(low).collect();
    r.step("the reduction done; on a day where P's cluster has an identityTDH of 20", |s, r| {
        rs(r, s, &by_a, qb, 35, 13, 16, 1, "")
    });
    r.step("the same to +25", |s, r| rs(r, s, &by_a, qb, 25, 13, 17, 1, ""));
    *r.day.leaves.borrow_mut() = leaves.clone();
    r.step("RATING_SET by A of QC, NIC -20", |s, r| rs(r, s, &by_a, qc, -20, 0, 18, 2, ""));
    r.step("QB becomes HELD (5.7)", |s, r| rs(r, s, &by_a, qb, 28, 17, 19, 1, ""));
    r.step("QC starts merging into QB", |s, r| rs(r, s, &by_a, qc, -30, 18, 20, 2, ""));
    r.step("the same to -10, a smaller one", |s, r| rs(r, s, &by_a, qc, -10, 18, 21, 2, ""));
    r.step("a new REP rating of QC by A", |s, r| rs(r, s, &by_a, qc, 5, 0, 22, 1, ""));
    r.step("QC is MERGED; RATING_SET by A of QC to 0", |s, r| rs(r, s, &by_a, qc, 0, 21, 23, 2, ""));
    r.step("RATING_SET of a shared account, ACTIVE", |s, r| rs(r, s, &by_a, sa, 5, 0, 24, 1, ""));
    let nobody = keccak256(b"P61 handler nobody");
    r.step("RATING_SET of an id with no Principal record", |s, r| rs(r, s, &by_a, nobody, 5, 0, 25, 1, ""));

    // CAPABILITY_REVOKE, and the queue's NAMESPACE_CLEANUP.
    r.step("CAPABILITY_REVOKE by A of S's grant", |s, r| {
        let op = Op::CapabilityRevoke(CapabilityRevoke { grant_id: gs, expected_version: 1, p2p_seq_cutoff: 0 });
        r.tx(s, &by_a, &op, NOW, 26, txid("revoke"))?;
        Ok(json!({"revoked": hex(&gs)}))
    });
    let ran = queue_ran;
    let end0 = (NOW / DAY + 1) * DAY;
    let want = ran(&r.log[r.at]);
    r.step("the queue at the end of the day", |s, r| {
        let got = r.queue(s, end0)?;
        assert_eq!(got, want);
        Ok(Json::Null)
    });

    // HANDLE_CLAIM, and the cooldowns' and grants' ends.
    let t1 = end0 + 3_600_000;
    let claim = |r: &Run, s: &mut dyn StateWrite, by: &By, handle: &str, current: &str, at: u64| {
        let op = Op::HandleClaim(HandleClaim { handle: handle.into(), expected_current: current.into() });
        r.tx(s, by, &op, at, 27, txid("claim"))?;
        Ok(json!({"handle": handle, "reserved": current}))
    };
    r.step("HANDLE_CLAIM by P of beta", |s, r| claim(r, s, &by_a, "beta", "alpha", t1));
    r.step("a day later, HANDLE_CLAIM by P of gamma", |s, r| claim(r, s, &by_a, "gamma", "beta", t1 + DAY));
    let by_d = By::Wallet(qd, w("D"));
    r.step("at alpha's reservedUntil, HANDLE_CLAIM by QD of alpha", |s, r| {
        claim(r, s, &by_d, "alpha", "", t1 + 30 * DAY)
    });
    let end31 = ((t1 + 31 * DAY) / DAY + 1) * DAY;
    let want = ran(&r.log[r.at]);
    r.step("the queue after alpha's and beta's cooldowns", |s, r| {
        assert_eq!(r.queue(s, end31)?, want);
        Ok(Json::Null)
    });
    let end90 = ((NOW + 90 * DAY) / DAY + 1) * DAY;
    let want = ran(&r.log[r.at]);
    r.step("the queue after S's grant expires", |s, r| {
        assert_eq!(r.queue(s, end90)?, want);
        Ok(Json::Null)
    });

    // A keyType-1 session key whose address 5.7 later binds to P: the
    // wallet and the key share the namespaces (P, K2, lane).
    let t2 = end90 + DAY;
    let k2 = address_word(&w("K2"));
    r.step("CAPABILITY_GRANT by P of a keyType-1 key K2", |s, r| {
        let op = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: 1,
            grantee: k2,
            grantee_key_type: 1,
            grantee_public_key: vec![],
            ops: vec![0x0102, 0x0701],
            flags: 0,
            scopes: vec![],
            budgets: budgets.clone(),
            not_before: 0,
            expires_at: t2 + 10 * DAY,
            accept_mode: 1,
        });
        r.tx(s, &by_a, &op, t2, 27, txid("grant K2"))?;
        Ok(json!(hex(&ids::object_id(&txid("grant K2"), 0, ids::kind::CAPABILITY))))
    });
    // Its setRecords bind K2's address to P.
    r.step("5.7 binds K2's address to P", |s, _| {
        nonce::consume_in(s, &p, &k2, 2, 5).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    let end_k2 = ((t2 + 10 * DAY) / DAY + 1) * DAY;
    let want = ran(&r.log[r.at]);
    r.step("the queue after K2's grant expires", |s, r| {
        assert_eq!(r.queue(s, end_k2)?, want);
        Ok(Json::Null)
    });
    assert_eq!(nonce::expected(&r.s, &p, &k2, 2), Ok(6), "the floor keeps the wallet's next nonce");

    // BALANCE_TRANSFER (5.5): the details of a direct transfer.
    let t3 = end_k2 + 3_600_000;
    let one = 10u128.pow(18);
    let bt = |r: &Run, s: &mut dyn StateWrite, kind: u8, to: B32, amount: u128| -> Result<Json, Fail> {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount,
            recipient_kind: kind,
            recipient: to,
            memo: ZERO32,
        });
        r.tx(s, &by_a, &op, t3, 40, txid("transfer"))?;
        Ok(Json::Null)
    };
    let word = |l: &str| address_word(&w(l));
    // draft C: its setRecords give P 10 $fake6529.
    let absent = keccak256(b"P61 a principal that does not exist");
    r.step("BALANCE_TRANSFER by P to a principal with no record", |s, r| bt(r, s, 1, absent, one));
    r.step("BALANCE_TRANSFER by P of 1 $fake6529 to the principal QB", |s, r| bt(r, s, 1, qb, one));
    r.step("BALANCE_TRANSFER by P of 0.5 $fake6529 to the address E", |s, r| bt(r, s, 2, word("E"), one / 2));
    r.step("BALANCE_TRANSFER by P of 1 $fake6529 to F, an address that has never signed", |s, r| {
        bt(r, s, 2, word("F"), one)
    });
    r.step("BALANCE_TRANSFER by P to QC, MERGED", |s, r| bt(r, s, 1, qc, one));
    r.step("BALANCE_TRANSFER by P to an id with no Principal record", |s, r| bt(r, s, 1, nobody, one));
    r.step("BALANCE_TRANSFER by P to the address A2, bound to P", |s, r| bt(r, s, 2, word("A2"), one));
    r.step("BALANCE_TRANSFER by P of 100 $fake6529, more than its balance", |s, r| bt(r, s, 1, qb, 100 * one));
    r.step("BALANCE_TRANSFER by P of 0.5 $fake6529 to G", |s, r| bt(r, s, 2, word("G"), one / 2));
    let p0 = r.params.clone();
    r.params =
        Params { rules: chain_tx::rules::Rules { max_pending_per_recipient: 1, ..p0.rules.clone() }, ..p0.clone() };
    r.step("BALANCE_TRANSFER by P of 1 $fake6529 to F again", |s, r| bt(r, s, 2, word("F"), one));
    r.params = p0;
    // draft B: a handler that runs out of maxWork. Its setRecords bind 16
    // wallets to P; RATING_SET's bound is then all its work, at the least
    // maxWork step 9 admits, with the envelope's worst state counted.
    let least = chain_exec::work::admission_bound(
        &Op::RatingSet(RatingSet {
            matter: 1,
            target_kind: 1,
            target: qd,
            category: cat,
            category_name: String::new(),
            value: 5,
            prior_version: 0,
        }),
        &[chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] }],
        &r.params,
        false,
    )
    .unwrap();
    assert_eq!(Some(least), r.log[r.at]["maxWork"].as_u64());
    r.max_work = Some(least);
    r.step("P holds 16 wallets. RATING_SET by P of QD, a new REP rating of +5", |s, r| {
        rs(r, s, &by_a, qd, 5, 0, 40, 1, "")
    });
    r.max_work = None;
    assert_eq!(r.at, r.log.len());
    eprintln!("the handlers log: {} records read, each left out of two witnesses", r.reads);
    assert!(!records::exists(&r.s, &keys::capability(&gs)).unwrap());
}

/// K, the keyType-1 session key the handlers log grants P, signs its next
/// transaction on lane 0 as signed bytes, through steps 1 to 10 with
/// section 6's fee step (`tx::admit_signed_at`, then
/// `tx::execute_charged`): PROFILE_REPLACE for P, and NONCE_SKIP of its own
/// lane, which a key signs without its grant listing it (1.3) and which
/// POLICY governs for a wallet. K's address is bound to no one: a session
/// key is no wallet, so neither the binding check nor a policy's rule reads
/// it (chain-tx's `Recovered::resolve`, draft D). With no policy each is
/// admitted and runs; with P's policy in force, over wallet A for MONEY and
/// POLICY, each is admitted too, outside both rules, so it counts against
/// the daily fee allowance and its charge goes to FeeSpend.
fn k_signs_its_next_transaction(r: &Run, p: B32, grant: B32, a: &[u8; 20]) {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    use chain_exec::typed::AccountPolicy;
    use chain_exec::TxOutcome;
    use chain_tx::envelope::SignedTx;
    use chain_tx::rules::Rules;
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
    use chain_tx::testing::Wallet;
    let network = [0x65; 32];
    let k = Wallet::from_seed(b"P61 handler wallet K");
    let h = TxHeader {
        rule_version: 1,
        principal: p,
        key_type: 1,
        key_id: k.key_id(),
        auth_ref: grant,
        nonce_lane: 0,
        nonce: 1,
        not_before: NOW - 60_000,
        expires_at: NOW + 60_000,
        fee_mode: 3,
        max_fee: 10u128.pow(19),
        max_work: 200_000,
        ..TxHeader::default()
    };
    let doc = [&[0x01, 0x55, 0x12, 0x20][..], &keccak256(b"P61 handler profile of K")[..]].concat();
    let signed = |op: Op| {
        let body = op.to_value();
        let mut tx = SignedTx {
            network_id: network,
            header: h.clone(),
            op_type: op.code(),
            op_version: 1,
            body,
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![k.entry(&id)];
        tx.encode().unwrap()
    };
    let txs = [
        signed(Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: doc })),
        signed(Op::NonceSkip(NonceSkip { key_id: k.key_id(), lane: 0, new_next: 5 })),
    ];
    let rules = Rules::with_later_ops(network);
    let params =
        Params { rules: chain_tx::rules::Rules { network_id: network, ..r.params.rules.clone() }, ..r.params.clone() };
    let block = Block { height: 30, time_ms: NOW };
    let fee_rules = FeeRules::v1();
    let floor = BlockFees {
        fee_rules: &fee_rules,
        base_fees: fee_rules.first_base_fees(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let run = |s: &State, raw: &[u8]| -> (bool, TxOutcome) {
        let (adm, signers) = match chain_exec::tx::admit_signed_at(s, raw, &rules, &block, &chain_tx::sig::Native) {
            Ok(x) => x,
            Err(f) => panic!("K's transaction refused before step 9: {f:?}"),
        };
        let env = Env { block, params: &params, tdh: &r.day, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let fee = FeeStep::new(&floor, signers.fee_allowance, &rules);
        (signers.fee_allowance, chain_exec::tx::execute_charged(s, &env, &adm, &signers.cosigners, &fee).unwrap())
    };
    let ok = |out: &TxOutcome| match out {
        TxOutcome::Executed(e) => (e.code, e.detail),
        TxOutcome::Inadmissible(r) => panic!("K's transaction is inadmissible: {r:?}"),
    };
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let pol = Policy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
    );
    let mut governed = r.s.copy_full();
    chain_exec::policy::put(&mut governed, &p, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    assert!(!records::exists(&r.s, &keys::account_policy(&p)).unwrap());
    for raw in &txs {
        // No policy: admitted, not counted.
        let (counted, out) = run(&r.s, raw);
        assert_eq!((counted, ok(&out)), (false, (0, 0)));
        // P's policy over wallet A: admitted, and counted.
        let (counted, out) = run(&governed, raw);
        assert_eq!((counted, ok(&out)), (true, (0, 0)));
        let TxOutcome::Executed(e) = out else { unreachable!() };
        let mut after = governed.copy_full();
        after.apply(&e.diff).unwrap();
        let spent = chain_exec::fees::spent_today(&after, &p, NOW).unwrap();
        assert_eq!(Some(spent), e.fee.map(|c| c.charge), "the charge goes to FeeSpend");
    }
    // A tip under P's policy is 0x0213 (1.9), and an inactive grant 0x0207.
    // The grant is signer resolution, 5.7's part 2, so with both it is
    // 0x0207: a grant that has expired with its SessionKey still ACTIVE
    // (GRANT_END not yet run), and one marked REVOKED.
    let tipped = {
        let body = Op::ProfileReplace(ProfileReplace {
            expected_version: 0,
            doc_cid: [&[0x01, 0x55, 0x12, 0x20][..], &[0x4b; 32][..]].concat(),
        });
        let mut tx = SignedTx {
            network_id: network,
            header: TxHeader { tip_per_ru: 1_000_000_000, ..h.clone() },
            op_type: body.code(),
            op_version: 1,
            body: body.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![k.entry(&id)];
        tx.encode().unwrap()
    };
    let refusal = |s: &State| match chain_exec::tx::admit_signed_at(s, &tipped, &rules, &block, &chain_tx::sig::Native)
    {
        Err(Fail::Rule(r)) => (r.code, r.detail),
        other => panic!("K's tipped transaction: {:?}", other.map(|_| ())),
    };
    let tip_rule = chain_tx::codes::Reject::header(chain_tx::codes::TIP_NEEDS_MONEY, 15);
    assert_eq!(refusal(&governed), (tip_rule.code, tip_rule.detail), "a live grant: the tip rule");
    let inactive = chain_tx::codes::Reject::header(chain_tx::codes::GRANT_INACTIVE, 5);
    let gk = keys::capability(&grant);
    let g = typed::get::<Capability, _>(&governed, &gk).unwrap();
    for changed in [Capability { expires_at: NOW - 1, ..g.clone() }, Capability { status: Capability::REVOKED, ..g }] {
        let mut s = governed.copy_full();
        typed::put(&mut s, &gk, &changed).unwrap();
        assert_eq!(refusal(&s), (inactive.code, inactive.detail), "the grant before the tip rule");
    }
}

/// P28 §2.4's cid of a cluster: `H("6529.TdhIdentity.v1", wallets
/// ascending)`, as the reference's `cluster_id`.
fn cluster_id(wallets: &[[u8; 20]]) -> B32 {
    let mut ws = wallets.to_vec();
    ws.sort_unstable();
    let (head, n) = (chain_tx::hash::uint_word(64), chain_tx::hash::uint_word(ws.len() as u128));
    let words: Vec<B32> = ws.iter().map(address_word).collect();
    let tag = chain_tx::hash::tag("6529.TdhIdentity.v1");
    let mut parts: Vec<&[u8]> = vec![&tag, &head, &n];
    parts.extend(words.iter().map(|w| &w[..]));
    chain_tx::hash::keccak256_parts(&parts)
}

#[test]
fn the_adoption_log() {
    // CHAIN-SPEC 5.5, legacy adoption (P40's checks 3 to 5 and
    // effect 4) over reservations as 4.7's anchor writes them: the
    // vectors' `adoption` log, through IDENTITY_CREATE's and
    // HANDLE_CLAIM's handlers, each step's records, root and meter.
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let v = &all["5"]["adoption"];
    let log = v["log"].as_array().unwrap();
    assert_eq!(log.len(), 10, "the initial records and 9 steps");
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    let w = |l: &str| -> [u8; 20] { bytes(&v["wallets"][l]).try_into().unwrap() };
    // Day N: {A1, A2}, and B, C, D and E alone, each wallet's TDH 1,000
    // plus its first byte, as the reference's `Day` makes them.
    let mut leaves = Vec::new();
    for c in [vec![w("A1"), w("A2")], vec![w("B")], vec![w("C")], vec![w("D")], vec![w("E")]] {
        let cid = cluster_id(&c);
        let tdh = |x: &[u8; 20]| 1_000 + u64::from(x[0]);
        let total = c.iter().map(tdh).sum();
        for x in &c {
            leaves.push(TdhLeaf {
                wallet: *x,
                cid,
                identity_tdh: total,
                wallet_tdh: tdh(x),
                wallet_count: c.len() as u8,
            });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    let mut r = Run {
        s,
        day: Day { leaves: RefCell::new(leaves) },
        day_n: u(&v["dayN"]) as u32,
        params: Params::with_later_ops(),
        log: log[1..].to_vec(),
        at: 0,
        meter: RefCell::new(Meter::unlimited()),
        max_work: None,
        reads: 0,
    };
    let legacy = |i: usize| -> [u8; 16] { bytes(&v["reservations"][i]["legacyId"]).try_into().unwrap() };
    let until = u(&v["reservations"][0]["reservedUntil"]);
    // The reservations sort by legacyId: one, two, three.
    assert_eq!(v["reservations"][0]["handle"], "legacy_one");
    assert_eq!(v["reservations"][2]["handle"], "legacy_three");
    let unknown: [u8; 16] = keccak256(b"P61 execution vector legacy unknown")[..16].try_into().unwrap();
    let pid = |l: &str| ids::object_id(&txid(&format!("adopt {l}")), 0, ids::kind::PRINCIPAL);
    let (p1, p2) = (pid("A1"), pid("B"));
    assert_eq!((p1, p2), (b32(&v["principals"]["P1"]), b32(&v["principals"]["P2"])));
    let create = |r: &Run, s: &mut dyn StateWrite, who: &str, id: [u8; 16], at: u64| -> Result<Json, Fail> {
        let op = Op::IdentityCreate(IdentityCreate { legacy_id: id, handle: String::new(), profile_doc_cid: vec![] });
        r.tx(s, &By::Pre(w(who)), &op, at, 1, txid(&format!("adopt {who}")))?;
        Ok(json!(hex(&pid(who))))
    };
    // The records a step shows, as stored.
    let shown = |r: &Run, e: &Json| {
        for rec in e.get("records").and_then(Json::as_array).into_iter().flatten() {
            let k = &rec["key"];
            match rec["family"].as_str().unwrap() {
                "Principal" => {
                    let pr =
                        typed::get::<typed::Principal, _>(&r.s, &keys::principal(&b32(&k["principalId"]))).unwrap();
                    assert_eq!(json!(pr.handle), rec["value"]["handle"]);
                    assert_eq!(json!(pr.wallets), rec["value"]["wallets"]);
                }
                "Handle" => {
                    let hk = keys::handle(k["handle"].as_str().unwrap());
                    let h = typed::get::<typed::Handle, _>(&r.s, &hk).unwrap();
                    let got = json!({"principalId": hex(&h.principal_id), "status": h.status, "since": h.since,
                                     "reservedUntil": h.reserved_until});
                    assert_eq!(got, rec["value"]);
                }
                "LegacyId" => {
                    let id: [u8; 16] = bytes(&k["uuid"]).try_into().unwrap();
                    let l = typed::get::<typed::LegacyId, _>(&r.s, &keys::legacy_id(typed::LegacyId::PROFILE, &id))
                        .unwrap();
                    assert_eq!(json!(hex(&l.object_id)), rec["value"]["objectId"]);
                    let until = l.reservation.as_ref().map_or(0, |x| x.reserved_until);
                    assert_eq!(json!(until), rec["value"]["reservation"]["reservedUntil"]);
                }
                other => panic!("a family the log doesn't show: {other}"),
            }
        }
    };
    r.step("IDENTITY_CREATE by A1 with reservation one's legacyId", |s, r| create(r, s, "A1", legacy(0), NOW));
    shown(&r, &log[1]);
    r.step("IDENTITY_CREATE by B with reservation two's legacyId", |s, r| create(r, s, "B", legacy(1), NOW));
    shown(&r, &log[2]);
    r.step("IDENTITY_CREATE by A2, bound to P1", |s, r| create(r, s, "A2", unknown, NOW));
    r.step("IDENTITY_CREATE by D with a legacyId no reservation names", |s, r| create(r, s, "D", unknown, NOW));
    r.step("IDENTITY_CREATE by E with reservation one's legacyId", |s, r| create(r, s, "E", legacy(0), NOW));
    r.step("IDENTITY_CREATE by D with reservation three's legacyId", |s, r| create(r, s, "D", legacy(2), NOW));
    let claim = |r: &Run, s: &mut dyn StateWrite, at: u64| -> Result<Json, Fail> {
        let op = Op::HandleClaim(HandleClaim { handle: "legacy_three".into(), expected_current: String::new() });
        r.tx(s, &By::Wallet(p2, w("B")), &op, at, 1, txid("adopt claim"))?;
        Ok(json!({"handle": "legacy_three", "reserved": ""}))
    };
    r.step("HANDLE_CLAIM by P2 of legacy_three a millisecond before", |s, r| claim(r, s, until - 1));
    r.step("IDENTITY_CREATE by C with reservation three's legacyId at its reservedUntil", |s, r| {
        create(r, s, "C", legacy(2), until)
    });
    r.step("HANDLE_CLAIM by P2 of legacy_three at its reservedUntil", |s, r| claim(r, s, until));
    shown(&r, &log[9]);
    assert_eq!(r.at, r.log.len());
    eprintln!("the adoption log: {} records read, each left out of two witnesses", r.reads);
}

/// A day's wallet list from clusters, as the reference's `IS.Day` makes
/// one: each wallet's TDH 1,000 plus its address's first byte, its
/// cluster's sum the identity's.
fn day_leaves(clusters: &[&[[u8; 20]]]) -> Vec<TdhLeaf> {
    let mut out = vec![];
    for c in clusters {
        let cid = cluster_id(c);
        let total: u64 = c.iter().map(|w| 1_000 + u64::from(w[0])).sum();
        for w in c.iter() {
            out.push(TdhLeaf {
                wallet: *w,
                cid,
                identity_tdh: total,
                wallet_tdh: 1_000 + u64::from(w[0]),
                wallet_count: c.len() as u8,
            });
        }
    }
    out.sort_by_key(|l| l.wallet);
    out
}

#[test]
fn the_handler_codes_log() {
    let all: Json = {
        let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    };
    let v = &all["5"]["handlerCodes"];
    let log = v["log"].as_array().unwrap();
    assert_eq!(log.len(), 39, "the initial records and 38 steps");
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(hex(&s.roots().0), log[0]["appStateRoot"].as_str().unwrap());
    let w = |l: &str| -> [u8; 20] { bytes(&v["wallets"][l]).try_into().unwrap() };
    let tx = |label: &str| txid(&format!("codes {label}"));
    let day = day_leaves(&[&[w("A"), w("A2")], &[w("B")], &[w("C")], &[w("F")]]);
    let later = day_leaves(&[&[w("A")], &[w("A2"), w("F")], &[w("B")], &[w("C")]]);
    let mut r = Run {
        s,
        day: Day { leaves: RefCell::new(day.clone()) },
        day_n: u(&v["dayN"]) as u32,
        params: Params::with_later_ops(),
        log: log[1..].to_vec(),
        at: 0,
        meter: RefCell::new(Meter::unlimited()),
        max_work: None,
        reads: 0,
    };
    let pr = |l: &str| b32(&v["principals"][l]);
    let (p, qb, qc) = (pr("P"), pr("QB"), pr("QC"));
    assert_eq!(p, ids::object_id(&tx("create A"), 0, ids::kind::PRINCIPAL));
    let (s_key, s_pub) = (b32(&v["sessionKey"]["keyId"]), bytes(&v["sessionKey"]["publicKey"]));
    let by_a = By::Wallet(p, w("A"));

    // IDENTITY_CREATE and HANDLE_CLAIM.
    let create = |r: &Run, s: &mut dyn StateWrite, who: &str, label: &str, handle: &str| -> Result<Json, Fail> {
        let op =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: handle.into(), profile_doc_cid: vec![] });
        r.tx(s, &By::Pre(w(who)), &op, NOW, 1, tx(label))?;
        Ok(json!(hex(&ids::object_id(&tx(label), 0, ids::kind::PRINCIPAL))))
    };
    r.step("IDENTITY_CREATE by A with the handle alpha", |s, r| create(r, s, "A", "create A", "alpha"));
    r.step("IDENTITY_CREATE by B with the handle beta", |s, r| create(r, s, "B", "create B", "beta"));
    // Read on a day whose cluster of F also holds A2, bound to P.
    *r.day.leaves.borrow_mut() = later;
    r.step("IDENTITY_CREATE by F, read on a day whose cluster of F also holds A2", |s, r| {
        create(r, s, "F", "create F", "")
    });
    *r.day.leaves.borrow_mut() = day.clone();
    r.step("IDENTITY_CREATE by C with the handle alpha, CLAIMED by P", |s, r| create(r, s, "C", "create C", "alpha"));
    let claim = |r: &Run, s: &mut dyn StateWrite, by: &By, handle: &str, current: &str| -> Result<Json, Fail> {
        let op = Op::HandleClaim(HandleClaim { handle: handle.into(), expected_current: current.into() });
        r.tx(s, by, &op, NOW, 1, tx("claim"))?;
        Ok(json!({"handle": handle, "reserved": current}))
    };
    let by_b = By::Wallet(qb, w("B"));
    r.step("HANDLE_CLAIM by QB of delta", |s, r| claim(r, s, &by_b, "delta", "beta"));
    r.step("IDENTITY_CREATE by C with the handle beta, RESERVED", |s, r| create(r, s, "C", "create C", "beta"));
    r.step("IDENTITY_CREATE by C with no handle", |s, r| create(r, s, "C", "create C", ""));
    assert_eq!(qc, ids::object_id(&tx("create C"), 0, ids::kind::PRINCIPAL));
    r.step("HANDLE_CLAIM by P of gamma with expectedCurrent beta", |s, r| claim(r, s, &by_a, "gamma", "beta"));
    r.step("HANDLE_CLAIM by P of delta, CLAIMED by QB", |s, r| claim(r, s, &by_a, "delta", "alpha"));

    // PROFILE_REPLACE.
    let cid = |l: &str| [&[0x01, 0x55][..], &keccak256(format!("P61 codes profile {l}").as_bytes())[..]].concat();
    let profile = |r: &Run, s: &mut dyn StateWrite, version: u32, doc: Vec<u8>| -> Result<Json, Fail> {
        let op = Op::ProfileReplace(ProfileReplace { expected_version: version, doc_cid: doc });
        r.tx(s, &by_a, &op, NOW, 2, tx("profile"))?;
        Ok(json!({"version": version + 1}))
    };
    r.step("PROFILE_REPLACE by P with expectedVersion 0, P having no profile", |s, r| profile(r, s, 0, cid("one")));
    r.step("PROFILE_REPLACE by P with expectedVersion 0 again", |s, r| profile(r, s, 0, cid("two")));
    r.step("PROFILE_REPLACE by P with expectedVersion 1 and the stored docCid", |s, r| profile(r, s, 1, cid("one")));

    // NONCE_SKIP at the edges of P40's range.
    let ak = address_word(&w("A"));
    let skip = |r: &Run, s: &mut dyn StateWrite, lane: u32, new_next: u64| -> Result<Json, Fail> {
        r.tx(s, &by_a, &Op::NonceSkip(NonceSkip { key_id: ak, lane, new_next }), NOW, 2, tx("skip"))?;
        Ok(json!({"next": new_next}))
    };
    r.step("NONCE_SKIP by P of A's lane 0, next 0, to 2^20 + 1", |s, r| skip(r, s, 0, (1 << 20) + 1));
    // Its setRecords put next at 2^64 - 2^20.
    r.step("NONCE_SKIP of A's lane 1, next 2^64 - 2^20, to 2^64 - 1", |s, r| skip(r, s, 1, u64::MAX));
    r.step("NONCE_SKIP of A's lane 1 to 2^64 - 1 again", |s, r| skip(r, s, 1, u64::MAX));

    // CAPABILITY_GRANT and CAPABILITY_REVOKE.
    let budgets = vec![
        BudgetLimit { kind: budget::FEE, asset_id: ids::asset_fake6529(), limit: 10u128.pow(18) },
        BudgetLimit { kind: budget::REP, asset_id: ZERO32, limit: 100 },
    ];
    let grant = |r: &Run, s: &mut dyn StateWrite, label: &str, key: B32, kind: u8, public: &[u8], expires: u64| {
        let op = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: 1,
            grantee: key,
            grantee_key_type: kind,
            grantee_public_key: public.to_vec(),
            ops: vec![0x0102, 0x0701],
            flags: 0,
            scopes: vec![],
            budgets: budgets.clone(),
            not_before: 0,
            expires_at: expires,
            accept_mode: 1,
        });
        r.tx(s, &by_a, &op, NOW, 1, tx(label))?;
        Ok(json!(hex(&ids::object_id(&tx(label), 0, ids::kind::CAPABILITY))))
    };
    r.step("CAPABILITY_GRANT with expiresAt the block's time", |s, r| {
        grant(r, s, "grant early", s_key, 2, &s_pub, NOW)
    });
    r.step("CAPABILITY_GRANT of the Ed25519 key S for 10 days", |s, r| {
        grant(r, s, "grant S", s_key, 2, &s_pub, NOW + 10 * DAY)
    });
    let gs = b32(&v["grant"]);
    assert_eq!(gs, ids::object_id(&tx("grant S"), 0, ids::kind::CAPABILITY));
    r.step("CAPABILITY_GRANT of S again while it is ACTIVE", |s, r| {
        grant(r, s, "grant S again", s_key, 2, &s_pub, NOW + 10 * DAY)
    });
    r.step("S signs on lane 4 with nonce 6", |s, _| {
        nonce::consume_in(s, &p, &s_key, 4, 6).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    // The reference's wallet("codes K"): its secret is
    // keccak256("P61 handler wallet codes K").
    let k_word = address_word(&chain_tx::testing::Wallet::from_seed(b"P61 handler wallet codes K").address());
    let p0 = r.params.clone();
    r.params = Params { rules: chain_tx::rules::Rules { max_session_keys: 1, ..p0.rules.clone() }, ..p0.clone() };
    r.step("CAPABILITY_GRANT of a keyType-1 key K with maxSessionKeys 1", |s, r| {
        grant(r, s, "grant K", k_word, 1, &[], NOW + 10 * DAY)
    });
    r.params = Params {
        rules: chain_tx::rules::Rules { max_session_keys: 2, max_grants: 1, ..p0.rules.clone() },
        ..p0.clone()
    };
    r.step("the same with maxSessionKeys 2 and maxGrants 1", |s, r| {
        grant(r, s, "grant K", k_word, 1, &[], NOW + 10 * DAY)
    });
    r.params = p0.clone();
    let revoke = |r: &Run, s: &mut dyn StateWrite, by: &By, grant_id: B32, version: u32| -> Result<Json, Fail> {
        let op = Op::CapabilityRevoke(CapabilityRevoke { grant_id, expected_version: version, p2p_seq_cutoff: 0 });
        r.tx(s, by, &op, NOW, 3, tx("revoke"))?;
        Ok(json!({"revoked": hex(&grant_id)}))
    };
    let nothing = keccak256(b"P61 codes no grant");
    r.step("CAPABILITY_REVOKE of a grant that does not exist", |s, r| revoke(r, s, &by_a, nothing, 1));
    r.step("CAPABILITY_REVOKE by QB of P's grant", |s, r| revoke(r, s, &by_b, gs, 1));
    r.step("CAPABILITY_REVOKE by P with expectedVersion 2", |s, r| revoke(r, s, &by_a, gs, 2));
    r.step("CAPABILITY_REVOKE by P of S's grant", |s, r| revoke(r, s, &by_a, gs, 1));
    r.step("CAPABILITY_REVOKE by P of the same grant, version 2", |s, r| revoke(r, s, &by_a, gs, 2));
    r.step("CAPABILITY_GRANT of S again, its SessionKey REVOKED", |s, r| {
        grant(r, s, "grant S anew", s_key, 2, &s_pub, NOW + 20 * DAY)
    });

    // The queue: NAMESPACE_CLEANUP and the two GRANT_ENDs.
    let ran = queue_ran;
    for (name, at) in [
        ("the queue at the end of the day", (NOW / DAY + 1) * DAY),
        ("the queue after the first grant's expiresAt", ((NOW + 10 * DAY) / DAY + 1) * DAY),
        ("the queue after the new grant's expiresAt", ((NOW + 20 * DAY) / DAY + 1) * DAY),
    ] {
        let want = ran(&r.log[r.at]);
        r.step(name, |s, r| {
            assert_eq!(r.queue(s, at)?, want);
            Ok(Json::Null)
        });
    }
    assert_eq!(typed::get::<typed::Principal, _>(&r.s, &keys::principal(&p)).unwrap().nonce_floor, 7);

    // RATING_SET.
    let cat = ids::category_id("Codes Category");
    let other = ids::category_id("Codes Other");
    let rs =
        |r: &Run, s: &mut dyn StateWrite, target: B32, value: i64, prior: u64, category: B32, name: &str, h: u64| {
            let op = Op::RatingSet(RatingSet {
                matter: 1,
                target_kind: 1,
                target,
                category,
                category_name: name.into(),
                value,
                prior_version: prior,
            });
            r.tx(s, &by_a, &op, NOW, h, tx("rate")).map(|()| Json::Null)
        };
    r.step("RATING_SET by P of QB at value 0, naming a category that does not exist", |s, r| {
        rs(r, s, qb, 0, 0, cat, "Codes Category", 10)
    });
    r.step("RATING_SET by P of QB, +5 in a category that neither exists nor is named", |s, r| {
        rs(r, s, qb, 5, 0, other, "", 10)
    });
    r.step("RATING_SET by P of QB, +5, at height 10", |s, r| rs(r, s, qb, 5, 0, cat, "", 10));
    r.step("RATING_SET by P of QB to +6 with priorVersion 0", |s, r| rs(r, s, qb, 6, 0, cat, "", 11));
    r.params = Params { rules: chain_tx::rules::Rules { max_ratings_per_rater: 1, ..p0.rules.clone() }, ..p0.clone() };
    r.step("RATING_SET by P of QC, a new rating, with maxRatingsPerRater 1", |s, r| rs(r, s, qc, 5, 0, cat, "", 12));
    // draft B: a value of 0 where P has no rating is no new rating, so
    // 0x2704 does not apply; it passes and writes nothing.
    r.step("the same at value 0", |s, r| rs(r, s, qc, 0, 0, cat, "", 12));
    r.params = p0;
    // Check 5's ceiling of 2^59, with a cap above it: its setRecords give
    // P 64 more ratings of maxVoteAbs, on a day where P's cluster has an
    // identityTDH of 2^60.
    let big: Vec<TdhLeaf> = day
        .iter()
        .map(|l| if [w("A"), w("A2")].contains(&l.wallet) { TdhLeaf { identity_tdh: 1 << 60, ..*l } } else { *l })
        .collect();
    *r.day.leaves.borrow_mut() = big;
    r.step("P gives 64 more REP ratings of 2^53 - 1", |s, r| rs(r, s, qc, 60, 0, cat, "", 13));
    r.step("the same at +59: new is 2^59, which passes", |s, r| rs(r, s, qc, 59, 0, cat, "", 14));
    let rb = typed::get::<typed::RaterBudget, _>(&r.s, &keys::rater_budget(&p, 1)).unwrap();
    assert_eq!(u128::from(rb.spent), chain_exec::handlers::rating::SPENT_MAX);
    assert_eq!(r.at, r.log.len());
    eprintln!("the handler codes log: {} records read, each left out of two witnesses", r.reads);
}
