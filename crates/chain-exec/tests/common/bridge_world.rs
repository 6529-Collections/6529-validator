//! Rule version 18's reference worlds (vectors-bridge.json's World and
//! `live_world`) on a state, through chain-exec's own steps, and the
//! vectors' snapshots compared with a state's records. tests/bridge_vectors.rs
//! replays the vectors' groups on them; chain-node's
//! tests/eth_bridge_expiry.rs runs the node's Ethereum duty and the block's
//! expiry queue over the same world.

#![allow(dead_code, unused_imports)]
pub use chain_exec::eth::{events, head, lines};
pub use chain_exec::typed::{self, EthHeader, EthInput, EthLine, SOURCE_HEAD};
pub use chain_exec::Fail;
pub use chain_state::keys;
pub use chain_state::State;
pub use chain_tx::codes::Reject;
pub use chain_tx::eth_input::{no_events, EthHead};
pub use chain_tx::eth_lines::{self as el, EthEvent, EthLineParam, EthLineRole, EventKind, ListedLine, Log};
pub use chain_tx::hash::{keccak256, unhex, unhex32, ListAcc, B32};
pub use chain_tx::ids::NETWORK_ID_CHAIN_1;
pub use chain_tx::rules::{EthStart, Rules};
pub use serde_json::Value;

pub const T0: u64 = 1_796_000_000_000;
pub const START: u64 = 25_000_000;
pub const START_TS: u64 = 1_795_999_000;

pub fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../chain-tx/vectors/spec/vectors-bridge.json")).unwrap()
}

pub fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

pub fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

pub fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

pub fn addr(x: u8) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[19] = x;
    a
}

pub fn u256(x: u128) -> Vec<u8> {
    let mut w = vec![0u8; 16];
    w.extend_from_slice(&x.to_be_bytes());
    w
}

pub fn w32(a: &[u8; 20]) -> Vec<u8> {
    let mut w = vec![0u8; 12];
    w.extend_from_slice(a);
    w
}

pub const REGISTER: u8 = 0x61;
pub const GATEWAY: u8 = 0x62;
pub const ESCROW: u8 = 0x63;
pub const ALICE: u8 = 0xA1;
pub const BOB: u8 = 0xB0;

pub fn code(account: &[u8; 20]) -> B32 {
    match account[19] {
        REGISTER => keccak256(b"register code"),
        GATEWAY => keccak256(b"gateway code"),
        ESCROW => keccak256(b"escrow code"),
        _ => keccak256(&[&b"code"[..], account].concat()),
    }
}

pub fn head_of(number: u64, ts: u64) -> EthHead {
    EthHead {
        number,
        hash: keccak256(format!("h{number}").as_bytes()),
        state_root: keccak256(format!("s{number}").as_bytes()),
        receipts_root: keccak256(format!("r{number}").as_bytes()),
        timestamp: ts,
    }
}

pub fn param(account: u8, role: u8) -> EthLineParam {
    let a = addr(account);
    EthLineParam { account: a, code_hash: code(&a), role, rank: 1, share: 4, last_block: 0 }
}

/// A refusal as the vectors give it: the code and the detail, a field's
/// number for a transaction's.
pub fn refused(r: Reject) -> (u64, u64) {
    let d = if r.detail >= 1 << 16 { r.detail >> 16 } else { r.detail };
    (u64::from(r.code), u64::from(d))
}

pub fn want_refused(v: &Value) -> (u64, u64) {
    (u64::from_str_radix(s(&v["code"]).trim_start_matches("0x"), 16).unwrap(), n(&v["detail"]))
}

/// A head's events with their lines' accounts; a refusal's code and
/// detail; a change made to an item.
pub type Events = Vec<(EthEvent, [u8; 20])>;
pub type Refusal = (u64, u64);
pub type Mutation = Box<dyn Fn(&mut el::EthEvents)>;

/// The reference's World on a state.
pub struct World {
    pub s: State,
    pub r: Rules,
    pub now: u64,
    /// `ethItemAcc` and the outbox's list, the node's frontiers.
    pub acc: ListAcc,
    pub outbox: ListAcc,
}

pub fn copy_of(w: &World) -> World {
    World { s: w.s.fork(), r: w.r.clone(), now: w.now, acc: w.acc.clone(), outbox: w.outbox.clone() }
}

impl World {
    pub fn new() -> World {
        let mut r = Rules::bridge_preview(
            NETWORK_ID_CHAIN_1,
            EthStart { number: START, hash: head_of(START, START_TS).hash, timestamp: START_TS },
        );
        r.eth_chain_id = 1;
        r.currency_asset = fake();
        let mut s = State::new();
        let inp = EthInput { seq: 0, head: head_of(START, START_TS), event_total: 0, oldest_head: 0 };
        typed::put(&mut s, &keys::eth_input(), &inp).unwrap();
        let h = head_of(START, START_TS);
        let rec = EthHeader {
            hash: h.hash,
            state_root: h.state_root,
            receipts_root: h.receipts_root,
            timestamp: h.timestamp,
            source: SOURCE_HEAD,
            added_ms: T0,
            next: 0,
        };
        typed::put(&mut s, &keys::eth_header(START), &rec).unwrap();
        lines::open(&mut s, &r).unwrap();
        World { s, r, now: T0, acc: head::item_acc(), outbox: chain_tx::outbox::acc() }
    }

    pub fn head(&self) -> EthHead {
        typed::get::<EthInput, _>(&self.s, &keys::eth_input()).unwrap().head
    }

    pub fn top(&self) -> u64 {
        lines::top(&self.s, &self.r).unwrap()
    }

    pub fn line(&self, i: u16) -> EthLine {
        lines::line(&self.s, i).unwrap().unwrap()
    }

    pub fn list(&mut self, i: u16, p: &EthLineParam) {
        lines::set_line(&mut self.s, &self.r, i, p, self.now).unwrap();
    }

    pub fn prove(&mut self, i: u16, account: u8, number: u64, code: &B32) -> Result<&'static str, Refusal> {
        let mut free = || -> Result<(), Fail> { Ok(()) };
        let a = addr(account);
        let l = lines::prove_check(&self.s, &self.r, i, &a, number, Some(code), self.now, &mut free).map_err(fail)?;
        let p =
            lines::prove_effects(&mut self.s, &self.r, i, l, number, Some(code), self.now, &mut free).map_err(fail)?;
        Ok(match p {
            lines::Proved::Live => "live",
            lines::Proved::Unchanged => "unchanged",
            lines::Proved::Changed => "changed",
        })
    }

    pub fn listed(&self) -> Vec<ListedLine> {
        lines::listed(&self.s).unwrap()
    }

    /// The events of head `number` from `logs`, with their accounts.
    pub fn events_of(&self, number: u64, logs: &[Log]) -> Events {
        el::events_of(logs, &self.listed(), self.head().number, number)
    }

    /// Commits head `number` (the next by default) at `ts` with the events
    /// of `logs`, as the keys compute them; the head's events.
    pub fn commit(&mut self, logs: &[Log], number: Option<u64>, ts: Option<u64>) -> Result<Events, Refusal> {
        let h0 = self.head();
        let number = number.unwrap_or_else(|| self.top());
        let ts = ts.unwrap_or(h0.timestamp + 12 * (number - h0.number));
        let evs = self.events_of(number, logs);
        let root = el::root_of(&evs);
        self.commit_head(&head_of(number, ts), &root)?;
        Ok(evs)
    }

    /// Rule version 13's commit with rule version 18's rule 8, the bar
    /// taken as passed.
    pub fn commit_head(&mut self, h: &EthHead, root: &B32) -> Result<(), Refusal> {
        if !events::head_rule_8(&self.s).unwrap() {
            return Err((u64::from(chain_tx::codes::ETH_ATTEST_HEAD), 8));
        }
        let inp = typed::get::<EthInput, _>(&self.s, &keys::eth_input()).unwrap();
        let (leaf, _) = head::commit(&mut self.s, h, root, self.now, &self.r, inp).unwrap();
        if let Some(l) = leaf {
            self.acc.push(l);
        }
        Ok(())
    }

    /// Carries every event of the committed head, `room` bytes an item.
    pub fn deliver_all(&mut self, evs: &Events, room: usize) -> Vec<el::EthEvents> {
        let mut out = Vec::new();
        while lines::deliver(&self.s).unwrap().unwrap().expect != no_events() {
            let d = lines::deliver(&self.s).unwrap().unwrap();
            let it = el::item_for(self.head().number, evs, d.delivered, room).unwrap();
            self.apply(&it).unwrap();
            out.push(it);
        }
        out
    }

    pub fn apply(&mut self, it: &el::EthEvents) -> Result<events::EventsRan, Refusal> {
        let block = chain_exec::Block { height: 10, time_ms: self.now };
        let ran = events::apply_item(&mut self.s, it, &self.r, &block).unwrap().map_err(refused)?;
        if let Some(l) = ran.leaf {
            self.acc.push(l);
        }
        Ok(ran)
    }

    pub fn input_root(&self) -> B32 {
        head::input_root(&self.s, &self.acc).unwrap()
    }
}

pub fn fail(f: Fail) -> (u64, u64) {
    match f {
        Fail::Rule(r) => refused(r),
        Fail::Stop(e) => panic!("{e:?}"),
    }
}

pub fn log(account: u8, block: u64, i: u32, topics: Vec<B32>, data: Vec<u8>) -> Log {
    Log { account: addr(account), block_number: block, log_index: i, topics, data }
}

pub fn topic(k: EventKind) -> B32 {
    k.topic0()
}

pub fn word(x: u128) -> B32 {
    u256(x).try_into().unwrap()
}

/// A line's record against the vectors' dict.
pub fn check_line(name: &str, got: &EthLine, want: &Value) {
    let a: [u8; 20] = unhex(s(&want["account"])).unwrap().try_into().unwrap();
    assert_eq!(got.account, a, "{name}: account");
    assert_eq!(got.code_hash, b32(&want["codeHash"]), "{name}: codeHash");
    let ours = [
        u64::from(got.role),
        u64::from(got.rank),
        u64::from(got.share),
        u64::from(got.state),
        got.listed_ms,
        got.proven_at,
        got.from_block,
        got.end_block,
        got.end_time,
        got.done_number,
        got.done_timestamp,
        u64::from(got.code_changed),
    ];
    let theirs: Vec<u64> = [
        "role",
        "rank",
        "share",
        "state",
        "listedMs",
        "provenAt",
        "fromBlock",
        "endBlock",
        "endTime",
        "doneNumber",
        "doneTimestamp",
        "codeChanged",
    ]
    .iter()
    .map(|k| n(&want[*k]))
    .collect();
    assert_eq!(ours.to_vec(), theirs, "{name}: role, rank, share, state, listedMs, provenAt, fromBlock, endBlock, endTime, doneNumber, doneTimestamp, codeChanged");
}

pub fn check_deliver(name: &str, w: &World, want: &Value) {
    let d = lines::deliver(&w.s).unwrap().unwrap();
    assert_eq!(d.expect, b32(&want["expect"]), "{name}: expect");
    assert_eq!(d.root, b32(&want["root"]), "{name}: root");
    assert_eq!(
        [u64::from(d.delivered), d.done_number, d.done_timestamp, u64::from(d.ending)],
        [n(&want["delivered"]), n(&want["doneNumber"]), n(&want["doneTimestamp"]), n(&want["ending"])],
        "{name}: delivered, doneNumber, doneTimestamp, ending"
    );
}

/// The parts of a snapshot this file's steps write: the head, the
/// delivery, eventTotal, the lines and ethInputRoot.
pub fn check_input_snap(name: &str, w: &World, snap: &Value) {
    assert_eq!(w.head().number, n(&snap["head"]), "{name}: head");
    check_deliver(name, w, &snap["deliver"]);
    let inp = typed::get::<EthInput, _>(&w.s, &keys::eth_input()).unwrap();
    assert_eq!(inp.event_total, n(&snap["eventTotal"]), "{name}: eventTotal");
    for (i, l) in snap["lines"].as_object().unwrap() {
        check_line(&format!("{name}: line {i}"), &w.line(i.parse().unwrap()), l);
    }
    assert_eq!(w.input_root(), b32(&snap["ethInputRoot"]), "{name}: ethInputRoot");
}

/// The reference's `live_world`: three lines listed and proven live, the
/// register named, a LOCKED and an ESCROWED line made, each contract's
/// cap and least record reported, and Alice holding 100 of the currency.
pub fn live_world() -> World {
    use chain_tx::bridge::{kind, status, BridgeContractsKey, BridgeLineKey};
    let mut w = World::new();
    w.list(1, &param(REGISTER, EthLineRole::CONSUMPTION_REGISTER));
    w.list(2, &param(GATEWAY, EthLineRole::W6529_GATEWAY));
    w.list(3, &param(ESCROW, EthLineRole::ASSET_ESCROW));
    for (i, a) in [(1, REGISTER), (2, GATEWAY), (3, ESCROW)] {
        w.prove(i, a, START, &code(&addr(a))).unwrap();
    }
    w.r.outbox_value_register = 1;
    w.commit(&[], None, None).unwrap();
    w.commit(&[], None, None).unwrap();
    w.r.bridge_line_keys[0] = BridgeLineKey {
        kind: kind::LOCKED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: addr(0x77),
        symbol_length: 0,
        symbol: [0; 11],
        cap: 10u128.pow(24),
        min_amount: 10u128.pow(18),
    };
    w.r.bridge_contracts_keys[0] = BridgeContractsKey { c: [addr(GATEWAY), [0; 20], [0; 20]] };
    w.r.bridge_line_keys[1] = BridgeLineKey {
        kind: kind::ESCROWED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0; 20],
        symbol_length: 4,
        symbol: *b"wETH\0\0\0\0\0\0\0",
        cap: 10u128.pow(22),
        min_amount: 10u128.pow(15),
    };
    w.r.bridge_contracts_keys[1] = BridgeContractsKey { c: [addr(ESCROW), [0; 20], [0; 20]] };
    assert_eq!(chain_exec::bridge::make_line(&mut w.s, &w.r, 1, 10).unwrap(), Some(0));
    assert_eq!(chain_exec::bridge::make_line(&mut w.s, &w.r, 2, 10).unwrap(), Some(0));
    let nxt = w.top();
    let ls = topic(EventKind::LimitSet);
    let reports = vec![
        log(GATEWAY, nxt - 20, 0, vec![ls, word(3)], u256(10u128.pow(24))),
        log(GATEWAY, nxt - 20, 1, vec![ls, word(5)], u256(10u128.pow(18))),
        log(ESCROW, nxt - 12, 0, vec![ls, word(1)], u256(10u128.pow(22))),
        log(ESCROW, nxt - 12, 1, vec![ls, word(5)], u256(10u128.pow(15))),
    ];
    let evs = w.commit(&reports, None, None).unwrap();
    w.deliver_all(&evs, 2_048);
    let fake = w.r.currency_asset;
    chain_exec::money::credit(
        &mut w.s,
        chain_state::keys::HolderKind::Address,
        &chain_tx::hash::address_word(&addr(ALICE)),
        &fake,
        100 * 10u128.pow(18),
    )
    .unwrap();
    w
}

// ------------------------------------------------------------ the bridge's groups

/// The vectors, which write every integer above 2^53 - 1 as a decimal
/// string.
pub fn big_vectors() -> Value {
    vectors()
}

/// A number of the vectors, a decimal string above 2^53 - 1.
pub fn big(v: &Value) -> u128 {
    match v {
        Value::String(x) => x.parse().unwrap_or_else(|_| panic!("{v}")),
        _ => u128::from(n(v)),
    }
}

pub fn fake() -> B32 {
    chain_tx::ids::derived_id(&[0; 32], 1, chain_tx::ids::kind::ASSET)
}

pub const E18: u128 = 1_000_000_000_000_000_000;

impl World {
    /// A transaction's handler for wallet `who` on an overlay, kept on
    /// success, as execution keeps a handler's writes.
    pub fn tx(
        &mut self,
        who: u8,
        tx_id: &B32,
        f: impl FnOnce(&mut dyn chain_state::state::StateWrite, &chain_exec::handlers::Cx<'_>) -> Result<(), Fail>,
    ) -> Result<(), Refusal> {
        self.tx_metered(who, tx_id, f).map(|_| ())
    }

    /// `tx`, with the opWork the handler added to its meter.
    pub fn tx_metered(
        &mut self,
        who: u8,
        tx_id: &B32,
        f: impl FnOnce(&mut dyn chain_state::state::StateWrite, &chain_exec::handlers::Cx<'_>) -> Result<(), Fail>,
    ) -> Result<u64, Refusal> {
        let p = chain_exec::Params::new(self.r.clone());
        let header = chain_tx::header::TxHeader::default();
        let signer = chain_exec::Signer::PreIdentity { address: addr(who) };
        let block = chain_exec::Block { height: 10, time_ms: self.now };
        let meter = chain_exec::meter::Meter::unlimited();
        let no_tdh = chain_exec::tdh::HeldLists::new();
        let ordinal = chain_exec::EntryOrdinal::new();
        let cx = chain_exec::handlers::Cx {
            header: &header,
            tx_id,
            signer: &signer,
            block: &block,
            params: &p,
            tdh: &no_tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = chain_state::Overlay::new(&self.s);
        let r = f(&mut o, &cx);
        match r {
            Ok(()) => {
                let d = o.into_diff();
                self.s.apply(&d).unwrap();
                // The outbox's list as the node keeps it: an entry the
                // handler appended joins it in its block.
                chain_exec::outbox::catch_up(&self.s, &mut self.outbox).unwrap();
                Ok(meter.op_work())
            }
            Err(e) => Err(fail(e)),
        }
    }

    /// BRIDGE_LOCK or BRIDGE_BURN to `to` on line `line`.
    pub fn transfer(
        &mut self,
        burn: bool,
        who: u8,
        line: u16,
        amount: u128,
        to: u8,
        tx: &[u8],
    ) -> Result<(u64, u64), Refusal> {
        let (line_id, recipient) = (chain_tx::bridge::line_id(line), chain_tx::hash::address_word(&addr(to)));
        self.transfer_body(burn, who, line_id, amount, recipient, tx)
    }

    /// BRIDGE_LOCK or BRIDGE_BURN: step 6, then the handler; the
    /// transfer's number and its entry's index.
    pub fn transfer_body(
        &mut self,
        burn: bool,
        who: u8,
        line_id: B32,
        amount: u128,
        recipient: B32,
        tx: &[u8],
    ) -> Result<(u64, u64), Refusal> {
        use chain_tx::bridge_ops::{check_burn, check_lock, BridgeBurn, BridgeLock};
        let tx_id = keccak256(tx);
        if burn {
            let o = BridgeBurn { line_id, amount, recipient };
            check_burn(&o).map_err(refused)?;
            self.tx(who, &tx_id, |s, cx| chain_exec::bridge::burn(s, cx, &o))?;
        } else {
            let o = BridgeLock { line_id, amount, recipient };
            check_lock(&o).map_err(refused)?;
            self.tx(who, &tx_id, |s, cx| chain_exec::bridge::lock(s, cx, &o))?;
        }
        let n = chain_exec::bridge::bridge_state(&self.s).unwrap().transfer_count;
        let t = typed::get::<typed::BridgeTransfer, _>(&self.s, &keys::bridge_transfer(n)).unwrap();
        chain_exec::outbox::catch_up(&self.s, &mut self.outbox).unwrap();
        Ok((n, t.outbox_index))
    }

    pub fn refund(&mut self, n: u64) -> Result<(), Refusal> {
        let o = chain_tx::bridge_ops::BridgeRefund { n };
        chain_tx::bridge_ops::check_refund(&o).map_err(refused)?;
        self.tx(ALICE, &[0x33; 32], |s, cx| chain_exec::bridge::refund(s, cx, &o))
    }

    /// Commits heads a week apart until the head is stamped at or past
    /// `t`.
    pub fn commit_until(&mut self, t: u64) {
        while self.head().timestamp < t {
            let ts = self.head().timestamp + 7 * 86_400;
            self.commit(&[], None, Some(ts)).unwrap();
        }
    }

    pub fn bline(&self, i: u16) -> typed::BridgeLine {
        chain_exec::bridge::line(&self.s, &chain_tx::bridge::line_id(i)).unwrap().unwrap()
    }

    pub fn put_bline(&mut self, i: u16, l: &typed::BridgeLine) {
        typed::put(&mut self.s, &keys::bridge_line(&chain_tx::bridge::line_id(i)), l).unwrap();
    }

    pub fn put_line(&mut self, i: u16, l: &EthLine) {
        typed::put(&mut self.s, &keys::eth_line(i), l).unwrap();
        typed::put(&mut self.s, &keys::eth_line_of(&l.account), &typed::EthLineOf { line: i }).unwrap();
    }

    pub fn balance(&self, kind: chain_state::keys::HolderKind, holder: &B32, asset: &B32) -> u128 {
        chain_exec::money::balance(&self.s, kind, holder, asset).unwrap()
    }

    /// The items OUTBOX_END has queued, in queue order.
    pub fn queued(&self) -> Vec<chain_state::queue::Item> {
        use chain_state::state::StateScan;
        let prefix = keys::family::QUEUE_ITEM.to_be_bytes();
        self.s
            .range(&prefix, None, usize::MAX)
            .unwrap()
            .into_iter()
            .filter_map(|(k, _)| {
                let bucket = u64::from_be_bytes(k[3..11].try_into().ok()?);
                let seq = u64::from_be_bytes(k[11..19].try_into().ok()?);
                chain_state::queue::item(&self.s, k[2], bucket, seq).ok()
            })
            .filter(|it| it.kind == chain_state::queue::OUTBOX_END)
            .collect()
    }

    /// Delivers every event of a head of `logs`, the handlers' results by
    /// event, as the reference's wrapped handlers record them.
    pub fn deliver_logs(&mut self, logs: &[Log]) -> Vec<(u16, &'static str)> {
        let evs = self.commit(logs, None, None).unwrap();
        let mut out = Vec::new();
        while lines::deliver(&self.s).unwrap().unwrap().expect != no_events() {
            let d = lines::deliver(&self.s).unwrap().unwrap();
            let it = el::item_for(self.head().number, &evs, d.delivered, 2_048).unwrap();
            let ran = self.apply(&it).unwrap();
            out.extend(ran.handled.into_iter().filter(|(_, r)| *r != "to nobody"));
        }
        out
    }
}

pub fn steps_of<'a>(v: &'a Value, group: &str) -> impl Fn(&str) -> &'a Value {
    let steps = v[group].as_array().unwrap();
    move |name: &str| steps.iter().find(|x| s(&x["step"]) == name).unwrap_or_else(|| panic!("{name}"))
}

pub fn hex_of(b: &[u8]) -> String {
    chain_tx::hash::hex(b)
}

// ------------------------------------------------------------ snapshots

/// A schema value as the vectors write it: an integer above 2^53 - 1 as a
/// decimal string, bytes as 0x-hex, a list or a struct as a list.
pub fn json_of(v: &chain_tx::schema::Value) -> Value {
    use chain_tx::schema::Value as V;
    match v {
        V::Uint(x) if *x < 1 << 53 => Value::from(*x as u64),
        V::Uint(x) => Value::from(x.to_string()),
        V::Int(x) => Value::from(x.to_string()),
        V::Bool(b) => Value::from(u8::from(*b)),
        V::Bytes(b) => Value::from(hex_of(b)),
        V::Str(x) => Value::from(x.clone()),
        V::List(l) | V::Struct(l) => Value::Array(l.iter().map(json_of).collect()),
    }
}

/// A record's fields by its family's names, as the vectors' dicts.
pub fn dict_of(family: u16, fields: &[chain_tx::schema::Value]) -> Value {
    let d = chain_state::records::family(family).unwrap();
    Value::Object(d.value_fields().iter().zip(fields).map(|((k, _), v)| (k.to_string(), json_of(v))).collect())
}

/// Every record of `family`, keyed as the vectors' maps key them (the
/// key's fields joined by "/"), each its dict, or its one field where
/// `single`.
pub fn family_map(w: &World, family: u16, single: bool) -> Value {
    use chain_state::state::StateScan;
    let rows = w.s.range(&family.to_be_bytes(), None, usize::MAX).unwrap();
    Value::Object(
        rows.into_iter()
            .map(|(k, v)| {
                let (_, kf) = chain_state::records::decode_key(&k).unwrap();
                let name: Vec<String> = kf
                    .iter()
                    .map(|f| match json_of(f) {
                        Value::String(x) => x,
                        other => other.to_string(),
                    })
                    .collect();
                let vf = chain_state::records::decode_value(family, &v).unwrap();
                (name.join("/"), if single { json_of(&vf[0]) } else { dict_of(family, &vf) })
            })
            .collect(),
    )
}

/// A singleton's dict, its zero value where it is absent.
pub fn singleton(w: &World, family: u16, key: &[u8]) -> Value {
    use chain_state::state::StateView;
    let vf = match w.s.get(key).unwrap() {
        Some(raw) => chain_state::records::decode_value(family, &raw).unwrap(),
        None => chain_state::records::zero_value(family).unwrap(),
    };
    dict_of(family, &vf)
}

/// The expiry queue's records as the vectors write them (4.4, the
/// reference's `Queue.records`): its head or null, each bucket's count by
/// bucket, and each item by "bucket/seq": its objectRef an entry's index,
/// or a job's id.
pub fn queue_records(w: &World) -> Value {
    use chain_state::queue::{self as q, EXPIRY};
    use chain_state::state::StateScan;
    let at = |k: &[u8], i: usize| u64::from_be_bytes(k[i..i + 8].try_into().unwrap());
    let head = if chain_state::records::exists(&w.s, &keys::queue(EXPIRY)).unwrap() {
        let h = q::head(&w.s, EXPIRY).unwrap();
        serde_json::json!({"headBucket": h.bucket, "headSeq": h.seq, "pending": h.pending})
    } else {
        Value::Null
    };
    let scan = |family: u16| w.s.range(&family.to_be_bytes(), None, usize::MAX).unwrap();
    let mut buckets = serde_json::Map::new();
    for (k, _) in scan(keys::family::QUEUE_BUCKET) {
        if k[2] == EXPIRY {
            let b = at(&k, 3);
            buckets.insert(b.to_string(), q::bucket_count(&w.s, EXPIRY, b).unwrap().into());
        }
    }
    let mut items = serde_json::Map::new();
    for (k, _) in scan(keys::family::QUEUE_ITEM) {
        if k[2] == EXPIRY {
            let (b, sq) = (at(&k, 3), at(&k, 11));
            let it = q::item(&w.s, EXPIRY, b, sq).unwrap();
            // An entry's index as a number; a job's id (CLAIM_END) as hex.
            let object_ref = if it.object_ref[..24].iter().all(|b| *b == 0) {
                Value::from(at(&it.object_ref, 24))
            } else {
                Value::from(hex_of(&it.object_ref))
            };
            let row = serde_json::json!({
                "kind": it.kind, "objectRef": object_ref, "dueTime": it.due_time, "data": hex_of(&it.data)
            });
            items.insert(format!("{b}/{sq}"), row);
        }
    }
    serde_json::json!({"Queue": head, "QueueBucket": buckets, "QueueItem": items})
}

/// A step's whole snapshot, the vectors' `state`: every section compared
/// with this state's records, and none left unread.
pub fn check_state(name: &str, w: &World, snap: &Value) {
    check_state_except(name, w, snap, &[]);
}

/// `check_state` with the sections `skip` names left out: a run that
/// reaches the step another way than the reference's (a run of the expiry
/// queue, which takes its items off as it runs them, where the reference
/// calls `run_end` on items it leaves queued) compares every other section
/// whole.
pub fn check_state_except(name: &str, w: &World, snap: &Value, skip: &[&str]) {
    use chain_state::keys::family as fam;
    const SECTIONS: [&str; 16] = [
        "head",
        "deliver",
        "eventTotal",
        "lines",
        "ethInputRoot",
        "outboxCount",
        "outboxRoot",
        "entries",
        "registers",
        "queue",
        "bridgeLines",
        "bridgeState",
        "transfers",
        "skips",
        "balances",
        "assets",
    ];
    let o = snap.as_object().unwrap();
    for k in o.keys() {
        assert!(SECTIONS.contains(&k.as_str()), "{name}: a section this file does not read, {k}");
    }
    for k in skip {
        assert!(SECTIONS.contains(k), "{name}: no section {k} to leave out");
    }
    let on = |k: &str| !skip.contains(&k);
    if on("head") {
        assert_eq!(w.head().number, n(&snap["head"]), "{name}: head");
    }
    if on("eventTotal") {
        let inp = typed::get::<EthInput, _>(&w.s, &keys::eth_input()).unwrap();
        assert_eq!(inp.event_total, n(&snap["eventTotal"]), "{name}: eventTotal");
    }
    if on("ethInputRoot") {
        assert_eq!(w.input_root(), b32(&snap["ethInputRoot"]), "{name}: ethInputRoot");
    }
    if on("deliver") {
        assert_eq!(singleton(w, fam::ETH_DELIVER, &keys::eth_deliver()), snap["deliver"], "{name}: deliver");
    }
    if on("lines") {
        assert_eq!(family_map(w, fam::ETH_LINE, false), snap["lines"], "{name}: lines");
    }
    if on("outboxCount") {
        let count = typed::get::<typed::OutboxState, _>(&w.s, &keys::outbox_state()).map_or(0, |x| x.count);
        assert_eq!(count, n(&snap["outboxCount"]), "{name}: outboxCount");
    }
    if on("outboxRoot") {
        let mut acc = w.outbox.clone();
        chain_exec::outbox::catch_up(&w.s, &mut acc).unwrap();
        assert_eq!(chain_tx::outbox::root_of(&acc), b32(&snap["outboxRoot"]), "{name}: outboxRoot");
    }
    if on("entries") {
        assert_eq!(family_map(w, fam::OUTBOX_ENTRY, false), snap["entries"], "{name}: entries");
    }
    if on("registers") {
        assert_eq!(family_map(w, fam::OUTBOX_REGISTER, true), snap["registers"], "{name}: registers");
    }
    if on("queue") {
        // The queue as 4.4's records (the reference's `Queue.records`,
        // the reference): the expiry queue's head, buckets and items.
        assert_eq!(queue_records(w), snap["queue"], "{name}: queue");
    }
    if on("bridgeLines") {
        assert_eq!(family_map(w, fam::BRIDGE_LINE, false), snap["bridgeLines"], "{name}: bridgeLines");
    }
    if on("bridgeState") {
        assert_eq!(singleton(w, fam::BRIDGE_STATE, &keys::bridge_state()), snap["bridgeState"], "{name}: bridgeState");
    }
    if on("transfers") {
        assert_eq!(family_map(w, fam::BRIDGE_TRANSFER, false), snap["transfers"], "{name}: transfers");
    }
    if on("skips") {
        assert_eq!(family_map(w, fam::BRIDGE_SKIP, true), snap["skips"], "{name}: skips");
    }
    if on("balances") {
        assert_eq!(family_map(w, fam::BALANCE, true), snap["balances"], "{name}: balances");
    }
    if on("assets") {
        // The reference holds of the currency's Asset record only what the
        // bridge writes (`burned`); every field it names is compared.
        let assets = family_map(w, fam::ASSET, false);
        let (ours, theirs) = (assets.as_object().unwrap(), snap["assets"].as_object().unwrap());
        assert_eq!(ours.keys().collect::<Vec<_>>(), theirs.keys().collect::<Vec<_>>(), "{name}: assets");
        for (id, want) in theirs {
            for (field, v) in want.as_object().unwrap() {
                assert_eq!(&ours[id][field], v, "{name}: asset {id}'s {field}");
            }
        }
    }
}
