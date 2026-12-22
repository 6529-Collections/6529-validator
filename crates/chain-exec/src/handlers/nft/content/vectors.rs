//! Rule version 18's content changes: the stateful vectors of
//! `vectors-nft-content.json` (the reference's `vectors_nft_content.py`
//! from `nft_content.py`; the fixture manifest pins the copy in chain-tx's
//! `vectors/spec`), replayed through the handlers. The stateless ones are
//! chain-tx's `tests/content_vectors.rs` and its wallet rules' tests.
//!
//! `contentHandlers`: one world, from works made PROPOSE and FROZEN to the
//! heir rule's cancel and offer after a merge. Each step is an NFT, market
//! or content transaction, run through the handlers on the world the steps
//! before left, or a merge reaching its end between two steps (`merge`),
//! which this replay applies as the reference does: the merged identity
//! MERGED with its `mergedInto`, the heir with it in its `mergedFrom`, and
//! the merged identity's wallets bound to the heir. After each step the
//! whole world is the vectors': each identity with its `mergedInto` and
//! `mergedFrom`, each binding, every NFT, market and content record byte
//! for byte, the numbers, every balance, `FeeShares.unassigned`, the
//! addresses that have signed and the queues. A transaction's result is
//! the vectors', and where they give one (each NFT and content step) its
//! opWork charged: the fixed opWork and what the handler added before it
//! ended. `shows`: the version a unit, or the pooled units at a holder,
//! show after a named step. `binds`: a numbered unit's bind before its
//! acceptance and after, and its work's before the offers and after, which
//! no offer moves (`market::work_bind`, `market::unit_bind`).
//!
//! `contentLimit`: a work's 64th version is its last. The work is made on
//! the start world as the reference makes it, with the bodies of the
//! steps above (w2's work with w1's mutability and powers, w2's class and
//! acceptance, each naming the new work); then 64 offers a gap apart,
//! versions 2 to 65, each with its result and opWork, the last refused
//! 0x1006, and the world after them is the vectors' `end`.
//!
//! The reference models no envelope but the Receivable it writes for its
//! signer: its handlers see the state after the fee reservation, as these
//! do, and each transaction proves its signing wallet first.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::nft_ops::{ClassAdd, CreatorAccept, WorkCreate};
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader};
use serde_json::Value as Json;

use crate::error::Fail;
use crate::handlers::market::{unit_bind, work_bind};
use crate::handlers::testkit::{NO_ORDINAL, NO_TDH};
use crate::handlers::Cx;
use crate::money;
use crate::numbers;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::typed::{self, AddressBinding, FeeShares, HoldingVersion, Principal, Unit, Work};

fn file() -> &'static Json {
    static F: OnceLock<Json> = OnceLock::new();
    F.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-nft-content.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn dec(j: &Json) -> u128 {
    s(j).parse().unwrap_or_else(|_| panic!("not a decimal: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap()
}

fn n8(j: &Json) -> u8 {
    j.as_u64().unwrap() as u8
}

/// The families the reference writes, compared byte for byte: the NFT's,
/// the market's and the content changes'.
const FAMILIES: [u16; 20] = [
    0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1713, 0x1714, 0x1715, 0x1716, 0x1717, 0x1705, 0x1706, 0x1729,
    0x172A, 0x172B, 0x171A, 0x1736, 0x1737, 0x1739,
];

/// The rule set the vectors run, rule version 18's as the reference's
/// `rules()` gives it: the NFT's, the market's and its heir rule, and the
/// content changes, the currency `cur`.
fn params(cur: B32) -> Params {
    let mut r = chain_tx::content::opened(Rules::market_preview([0; 32]));
    r.currency_asset = cur;
    Params::new(r)
}

/// The envelope's proof of an address word: its Receivable.
fn prove(st: &mut State, word: &B32) {
    chain_state::records::write(st, &keys::receivable(&word_address(word).unwrap()), vec![]).unwrap();
}

/// A world of the vectors as state: each principal with its `mergedInto`
/// and `mergedFrom`.
fn state_of(w: &Json) -> State {
    let mut st = State::new();
    for p in w["principals"].as_array().unwrap() {
        let (kind, status, merged_into) = (n8(&p[1]), n8(&p[2]), b32(&p[3]));
        let merged_from = p[4].as_array().unwrap().iter().map(b32).collect();
        let pr = Principal { kind, status, merged_into, merged_from, ..Principal::default() };
        typed::put(&mut st, &keys::principal(&b32(&p[0])), &pr).unwrap();
    }
    for b in w["bindings"].as_array().unwrap() {
        let a = word_address(&b32(&b[0])).unwrap();
        let bound = AddressBinding { principal_id: b32(&b[1]), via: 1, ..AddressBinding::default() };
        typed::put(&mut st, &keys::address_binding(&a), &bound).unwrap();
    }
    for b in w["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(n8(&b[0])).unwrap();
        money::credit(&mut st, kind, &b32(&b[1]), &b32(&b[2]), dec(&b[3])).unwrap();
    }
    let shares = FeeShares { unassigned: dec(&w["unassigned"]), ..FeeShares::default() };
    typed::put(&mut st, &keys::fee_shares(), &shares).unwrap();
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        for (i, n) in list.as_array().unwrap().iter().enumerate() {
            assert_eq!(n[1].as_u64(), Some(i as u64 + 1), "numbers in order");
            numbers::assign(&mut st, kind, &ZERO32, &b32(&n[0]), 0).unwrap();
        }
    }
    for r in w["records"].as_array().unwrap() {
        st.set(&bytes(&r[0]), bytes(&r[1])).unwrap();
    }
    for a in w["proven"].as_array().unwrap() {
        prove(&mut st, &b32(a));
    }
    assert_eq!(w["queue"].as_array().map(Vec::len), Some(0), "no RECEIPT_END in the start world");
    assert_eq!(w["marketQueue"].as_array().map(Vec::len), Some(0), "no ORDER_END in the start world");
    st
}

/// The keys of every record of `family`.
fn keys_of(st: &State, family: u16) -> Vec<Vec<u8>> {
    st.entries().unwrap().into_iter().filter(|(k, _)| keys::family_of(k) == Some(family)).map(|(k, _)| k).collect()
}

fn records(st: &State) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    st.entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k).is_some_and(|f| FAMILIES.contains(&f)))
        .collect()
}

fn balances(st: &State) -> BTreeSet<(u8, B32, B32, u128)> {
    st.entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::BALANCE))
        .map(|(k, _)| {
            let holder: B32 = k[3..35].try_into().unwrap();
            let asset: B32 = k[35..67].try_into().unwrap();
            (k[2], holder, asset, typed::get::<typed::Balance, _>(st, k).unwrap().amount)
        })
        .collect()
}

/// A queue item as the vectors list it: (kind, dueTime, objectRef, data).
type QueueRow = (u16, u64, B32, Vec<u8>);

/// The items of queue `q`.
fn items(st: &State, q: u8) -> BTreeSet<QueueRow> {
    keys_of(st, keys::family::QUEUE_ITEM)
        .into_iter()
        .filter(|k| k[2] == q)
        .map(|k| {
            let bucket = u64::from_be_bytes(k[3..11].try_into().unwrap());
            let seq = u64::from_be_bytes(k[11..19].try_into().unwrap());
            let it = queue::item(st, q, bucket, seq).unwrap();
            (it.kind, it.due_time, it.object_ref, it.data)
        })
        .collect()
}

/// `st` is the world `w`, whole.
fn is_world(st: &State, w: &Json, step: &str) {
    let principals = w["principals"].as_array().unwrap();
    for p in principals {
        let got = typed::get::<Principal, _>(st, &keys::principal(&b32(&p[0]))).unwrap();
        let merged_from: Vec<B32> = p[4].as_array().unwrap().iter().map(b32).collect();
        assert_eq!(
            (got.kind, got.status, got.merged_into, got.merged_from),
            (n8(&p[1]), n8(&p[2]), b32(&p[3]), merged_from),
            "{step}: the principal {}",
            s(&p[0])
        );
    }
    assert_eq!(keys_of(st, keys::family::PRINCIPAL).len(), principals.len(), "{step}: no other principal");
    let bindings = w["bindings"].as_array().unwrap();
    for b in bindings {
        let a = word_address(&b32(&b[0])).unwrap();
        let got = typed::get::<AddressBinding, _>(st, &keys::address_binding(&a)).unwrap();
        assert_eq!(got.principal_id, b32(&b[1]), "{step}: the binding of {}", s(&b[0]));
    }
    assert_eq!(keys_of(st, keys::family::ADDRESS_BINDING).len(), bindings.len(), "{step}: no other binding");
    let want: BTreeSet<(Vec<u8>, Vec<u8>)> =
        w["records"].as_array().unwrap().iter().map(|r| (bytes(&r[0]), bytes(&r[1]))).collect();
    let got = records(st);
    for (k, v) in got.symmetric_difference(&want) {
        let side = if got.contains(&(k.clone(), v.clone())) { "ours" } else { "theirs" };
        eprintln!("{step}: {side} {} = {}", hex(k), hex(v));
    }
    assert_eq!(got, want, "{step}: the records");
    let want: BTreeSet<(u8, B32, B32, u128)> =
        w["balances"].as_array().unwrap().iter().map(|b| (n8(&b[0]), b32(&b[1]), b32(&b[2]), dec(&b[3]))).collect();
    assert_eq!(balances(st), want, "{step}: the balances");
    let shares = typed::get::<FeeShares, _>(st, &keys::fee_shares()).unwrap();
    assert_eq!(shares.unassigned, dec(&w["unassigned"]), "{step}: FeeShares.unassigned");
    let proven: BTreeSet<B32> =
        keys_of(st, keys::family::RECEIVABLE).iter().map(|k| address_word(&k[2..22].try_into().unwrap())).collect();
    let want: BTreeSet<B32> = w["proven"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(proven, want, "{step}: the addresses that have signed");
    assert_eq!(w["queue"].as_array().map(Vec::len), Some(0), "{step}: no RECEIPT_END");
    assert!(items(st, queue::EXPIRY).is_empty(), "{step}: no RECEIPT_END of ours");
    let want: BTreeSet<QueueRow> = w["marketQueue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| {
            assert_eq!(q[0].as_u64(), Some(u64::from(queue::MARKET)), "{step}: the MARKET queue");
            (q[1].as_u64().unwrap() as u16, q[2].as_u64().unwrap(), b32(&q[3]), bytes(&q[4]))
        })
        .collect();
    assert_eq!(items(st, queue::MARKET), want, "{step}: the MARKET queue's items");
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        let list = list.as_array().unwrap();
        for n in list {
            let got = numbers::number_of(st, kind, &ZERO32, &b32(&n[0])).unwrap();
            assert_eq!(got, n[1].as_u64(), "{step}: number kind {kind} of {}", s(&n[0]));
        }
        assert_eq!(numbers::next(st, kind, &ZERO32).unwrap(), list.len() as u64 + 1, "{step}: no other number");
    }
}

/// The typed operation of `op` from its body's CE bytes.
fn op_of(op: u16, body: &[u8]) -> Op {
    let r = registry();
    let name = format!("{}Body", r.primary_type(op, 1).unwrap());
    let v = r.decode_body(&name, &mut Reader::new(body)).unwrap();
    Op::from_value(op, &v).unwrap_or_else(|| panic!("0x{op:04X} from its fields"))
}

/// A step's operation.
fn step_op(c: &Json) -> Op {
    op_of(u16::from_str_radix(&s(&c["op"])[2..], 16).unwrap(), &bytes(&c["body"]))
}

/// One transaction: who signs it, its txId and time, and the currency.
struct Tx<'a> {
    principal: B32,
    signer: B32,
    tx_id: B32,
    time_ms: u64,
    cur: B32,
    op: &'a Op,
}

/// Runs `t` on `st` through the handlers, its signing wallet proved first,
/// metered: the result, the state after (the proved state before on a
/// failure, as `tx` drops the rest) and the opWork charged: the fixed
/// opWork and what the handler added before it ended, where the rule set
/// prices the operation.
fn run(st: &State, t: &Tx<'_>) -> (Result<(), Fail>, State, Option<u64>) {
    let mut proved = st.copy_full();
    prove(&mut proved, &t.signer);
    let st = &proved;
    let address = word_address(&t.signer).unwrap();
    let signer = match t.principal == ZERO32 {
        true => Signer::PreIdentity { address },
        false => Signer::Wallet { address },
    };
    let header = TxHeader { principal: t.principal, key_type: 1, key_id: t.signer, ..TxHeader::default() };
    let params = params(t.cur);
    let meter = crate::meter::Meter::unlimited();
    let block = Block { height: 10, time_ms: t.time_ms };
    let cx = Cx {
        header: &header,
        tx_id: &t.tx_id,
        signer: &signer,
        block: &block,
        params: &params,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(st);
    let res = crate::handlers::run(&mut o, &cx, t.op);
    let charged = chain_tx::work::base_op_work_in(t.op.code(), &params.rules).map(|w| w + meter.op_work());
    match res {
        Ok(()) => {
            let d = o.into_diff();
            let mut after = st.copy_full();
            after.apply(&d).unwrap();
            (Ok(()), after, charged)
        }
        Err(e) => (Err(e), st.copy_full(), charged),
    }
}

/// A step's transaction.
fn tx_of<'a>(c: &Json, op: &'a Op) -> Tx<'a> {
    Tx {
        principal: b32(&c["principal"]),
        signer: b32(&c["signer"]),
        tx_id: b32(&c["txId"]),
        time_ms: c["timeMs"].as_u64().unwrap(),
        cur: b32(&c["currencyAsset"]),
        op,
    }
}

/// A merge of `from` into `into` reaching its end, as the reference sets
/// one (1.32): `from` MERGED with `mergedInto` `into`, which gains it in
/// `mergedFrom`, and each wallet bound to `from` bound to `into`.
fn merge(st: &State, from: &B32, into: &B32) -> State {
    let mut a = st.copy_full();
    let mut p = typed::get::<Principal, _>(&a, &keys::principal(from)).unwrap();
    (p.status, p.merged_into) = (Principal::MERGED, *into);
    typed::put(&mut a, &keys::principal(from), &p).unwrap();
    let mut heir = typed::get::<Principal, _>(&a, &keys::principal(into)).unwrap();
    heir.merged_from.push(*from);
    typed::put(&mut a, &keys::principal(into), &heir).unwrap();
    for k in keys_of(&a, keys::family::ADDRESS_BINDING) {
        let mut b = typed::get::<AddressBinding, _>(&a, &k).unwrap();
        if b.principal_id == *from {
            (b.principal_id, b.via) = (*into, AddressBinding::MERGED);
            typed::put(&mut a, &k, &b).unwrap();
        }
    }
    a
}

/// A result `[code, detail]` as a handler's.
fn want(j: &Json) -> Result<(), Fail> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    match code {
        0 => Ok(()),
        _ => Err(Fail::Rule(chain_tx::codes::Reject { code, detail })),
    }
}

/// The version a unit (`serial` above 0), or the pooled units at
/// `holder`, show: the Unit's `contentVersion`, or the holder's
/// HoldingVersion, 1 where none is kept.
fn shown(st: &State, work_id: &B32, class_index: u8, serial: u64, holder: &B32) -> u32 {
    let v = if serial == 0 {
        let k = keys::holding_version(work_id, class_index, holder);
        typed::get::<HoldingVersion, _>(st, &k).unwrap().version
    } else {
        typed::get::<Unit, _>(st, &keys::unit(work_id, class_index, serial)).unwrap().content_version
    };
    v.max(1)
}

/// The bind of a work, and of its unit `serial` of class `class_index`.
fn binds(st: &State, work_id: &B32, class_index: u8, serial: u64) -> (B32, B32) {
    let work = typed::get::<Work, _>(st, &keys::work(work_id)).unwrap();
    let wb = work_bind(work_id, &work);
    let unit = typed::get::<Unit, _>(st, &keys::unit(work_id, class_index, serial)).unwrap();
    (wb, unit_bind(&wb, class_index, serial, &unit))
}

/// The step named `name`.
fn step_named<'a>(steps: &'a [Json], name: &str) -> &'a Json {
    steps.iter().find(|c| c["name"] == name).unwrap_or_else(|| panic!("no step {name}"))
}

#[test]
fn every_step_and_its_whole_world() {
    let v = &file()["contentHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 115, "every step of the pinned file");
    // w1, the work the shows and the binds read: the first step's.
    let w1 = ids::object_id(&b32(&step_named(steps, "w1: made PROPOSE")["txId"]), 0, ids::kind::WORK);
    let shows = v["shows"].as_array().unwrap();
    let bind = &v["binds"];
    let (mut merges, mut metered, mut shown_n) = (0, 0, 0);
    for c in steps {
        let name = s(&c["name"]);
        // The binds before the offers and before the unit's acceptance.
        if name == "set: no such work" {
            assert_eq!(hex(&binds(&st, &w1, 2, 1).0), s(&bind["workBeforeOffers"]), "{name}: the work's bind");
        }
        if name == "market: BOB lists unit 1" {
            assert_eq!(hex(&binds(&st, &w1, 2, 1).1), s(&bind["unitBefore"]), "{name}: the unit's bind");
        }
        st = match c.get("merge") {
            Some(m) => {
                merges += 1;
                merge(&st, &b32(&m["from"]), &b32(&m["into"]))
            }
            None => {
                let op = step_op(c);
                let (r, after, charged) = run(&st, &tx_of(c, &op));
                assert_eq!(r, want(&c["result"]), "{name}");
                if let Some(w) = c.get("opWork") {
                    assert_eq!(charged, w.as_u64(), "{name}: the opWork charged");
                    metered += 1;
                }
                after
            }
        };
        is_world(&st, &c["after"], name);
        for x in shows.iter().filter(|x| x["after"] == name) {
            let (work_id, holder) = (b32(&x["workId"]), b32(&x["holder"]));
            let got = shown(&st, &work_id, n8(&x["classIndex"]), x["serial"].as_u64().unwrap(), &holder);
            assert_eq!(Some(u64::from(got)), x["version"].as_u64(), "{name}: shown {x}");
            shown_n += 1;
        }
        if name == "accept: unit 1 takes version 2" {
            let (wb, ub) = binds(&st, &w1, 2, 1);
            assert_eq!(hex(&ub), s(&bind["unitAfter"]), "{name}: the unit's bind moves");
            assert_eq!(hex(&wb), s(&bind["workAfterOffers"]), "{name}: no offer moves the work's bind");
        }
    }
    assert_ne!(bind["unitBefore"], bind["unitAfter"], "an acceptance moves a unit's bind");
    assert_eq!(bind["workBeforeOffers"], bind["workAfterOffers"], "an offer moves no bind");
    assert_eq!(merges, 1, "one merge, between two steps");
    assert_eq!(metered, 112, "every step with an opWork: all but the merge and the two market steps");
    assert_eq!(shown_n, shows.len(), "every show read");
}

/// The step after a merge reads the heir rule: Q, R's heir only once the
/// merge has ended, cancels R's ending from its own wallet and offers on
/// R's work, and not from R's old wallet, which signed the act.
#[test]
fn the_merge_step_comes_between_the_heirs_refusals_and_its_acts() {
    let steps = file()["contentHandlers"]["steps"].as_array().unwrap();
    let at = steps.iter().position(|c| c.get("merge").is_some()).expect("a merge step");
    let m = &steps[at];
    assert!(m.get("op").is_none() && m.get("result").is_none(), "a merge runs no transaction");
    let (before, after) = (&steps[at - 1], &steps[at + 1]);
    assert_ne!(before["result"][0], 0, "Q, not yet R's heir, is refused");
    assert_eq!(after["result"][0], 0x3420, "from R's old wallet, the act's own, 0x3420");
    assert_eq!(steps[at + 2]["result"][0], 0, "from Q's own wallet, the cancel goes on");
}

#[test]
fn the_64th_version_is_the_last() {
    let v = &file()["contentLimit"];
    let h = file()["contentHandlers"]["steps"].as_array().unwrap();
    let txid = |label: &str| keccak256(format!("content vectors tx {label}").as_bytes());
    let w9 = ids::object_id(&txid("w9"), 0, ids::kind::WORK);
    assert_eq!(hex(&w9), s(&v["workId"]), "w9's id from its transaction");
    // w2's body as `VN.work()` makes it, with w1's PROPOSE and EDIT;
    // w2's class and acceptance, naming w9.
    let made = match (step_op(step_named(h, "w2: made FROZEN")), step_op(step_named(h, "w1: made PROPOSE"))) {
        (Op::WorkCreate(w2), Op::WorkCreate(w1)) => {
            let (w1, w2) = (*w1, *w2);
            Op::WorkCreate(Box::new(WorkCreate { mutability: w1.mutability, powers: w1.powers, ..w2 }))
        }
        o => panic!("{o:?}"),
    };
    let class = match step_op(step_named(h, "w2: class 1")) {
        Op::ClassAdd(k) => Op::ClassAdd(Box::new(ClassAdd { work_id: w9, ..*k })),
        o => panic!("{o:?}"),
    };
    let accept = match step_op(step_named(h, "w2: accepted")) {
        Op::CreatorAccept(a) => Op::CreatorAccept(CreatorAccept { work_id: w9, ..a }),
        o => panic!("{o:?}"),
    };
    let first = step_named(h, "w1: made PROPOSE");
    let (p, alice, cur) = (b32(&first["principal"]), b32(&first["signer"]), b32(&first["currencyAsset"]));
    let t0 = first["timeMs"].as_u64().unwrap();
    let mut st = state_of(&file()["contentHandlers"]["start"]);
    for (op, label) in [(&made, "w9"), (&class, "w9k"), (&accept, "w9a")] {
        let t = Tx { principal: p, signer: alice, tx_id: txid(label), time_ms: t0, cur, op };
        let (r, after, _) = run(&st, &t);
        assert_eq!(r, Ok(()), "{label}");
        st = after;
    }
    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 64, "versions 2 to 65");
    for (i, c) in steps.iter().enumerate() {
        let n = c["version"].as_u64().unwrap();
        assert_eq!(n, i as u64 + 2, "in order");
        let op = op_of(code::CONTENT_SET, &bytes(&c["body"]));
        let t = Tx {
            principal: b32(&c["principal"]),
            signer: b32(&c["signer"]),
            tx_id: b32(&c["txId"]),
            time_ms: c["timeMs"].as_u64().unwrap(),
            cur,
            op: &op,
        };
        let (r, after, charged) = run(&st, &t);
        assert_eq!(r, want(&c["result"]), "version {n}");
        assert_eq!(charged, c["opWork"].as_u64(), "version {n}: the opWork charged");
        // Versions 2 to 64 go on; the 65th, a 64th offer, is refused.
        assert_eq!(r.is_ok(), n <= 64, "version {n}");
        st = after;
    }
    is_world(&st, &v["end"], "the limit's end");
}
