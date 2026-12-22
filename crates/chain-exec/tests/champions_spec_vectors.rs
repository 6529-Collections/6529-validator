//! Rule version 17's vectors, P61's "Founder-run champions", replayed
//! through the pipeline: chain-tx's `vectors/spec/vectors-champions.json`,
//! as vendored from the spec. Every record the file counts is replayed and
//! held to the file, but for the body-signature rule's tier 1 records
//! (below); a section that differs lists each difference and fails.
//! `the_file` prints how many checks the file holds.
//!
//! **The world** is the file's generator's: each identity's Principal,
//! BoundAt and AddressBinding (via 8), every wallet but N's proved, 200 in
//! the currency at each wallet and K's rule version 6 leftover of 5 at its
//! principal; P a proved wallet with no identity; M with two wallets; Meta
//! on the first day, the identity import done and the rating scan finished
//! that day. Keys, ids, CIDs and charters are the generator's.
//!
//! **A transaction** is built from its record (signer, principal,
//! co-signers, sponsor, joiner, MERGE_SOURCE and NEW_SIGNER entries,
//! maxWork) and the body the generator gives it, signed, and run: steps 1
//! to 6 from the bytes (`envelope::admit`), steps 7 to 9 in admission
//! (`tx::admit_signed_at`), then step 9 and the handler in execution
//! (`tx::execute_signed`), whose writes apply. Steps 1 to 6 are one stage
//! here, as are admission's and execution's step 9. A champion operation's
//! txId is checked on the generator's header (nonce 0, no window).
//!
//! **Departures**, where the replay can't run a record as the generator
//! does:
//! - the header that runs carries the nonce state expects, a window around
//!   the block's time, the sponsor's key as `sponsorRef`, and the rule
//!   set's most work where the record names no maxWork (the generator's
//!   10,000,000 is over it);
//! - no fee step runs, as the generator models no fee: a fee mode 2
//!   transaction is held to admission, and a record's success to its
//!   admission;
//! - each rater (A, C, D, E and F) holds TDH 1,000,000 on every day,
//!   which RATING_SET's budget reads and the generator doesn't model; a
//!   champion's TDH is the day's cap the generator gives it, one leaf at
//!   its wallet;
//! - the reference's checks world runs RATING_SET without a TDH budget,
//!   so the replay funds every rater of the checks as one of these;
//! - PTDH_RATE in F's name runs as F's RATING_SET of the same value;
//! - the rating scan's cut of one rating is `ratings::lists::set`, the
//!   write the scan's unit makes;
//! - a record's `appStateRoot`, `records`, `championOf` and `netFall` are
//!   not compared, since the generator's state holds other records (no
//!   nonces, no rating lists); the values its `after` names are. A
//!   CHAMPION_CREATE's `returned` is read, not compared: it names the
//!   champion the replay marks (`label_of`), and the record's txId holds
//!   that body to the file;
//! - IDENTITY_JOIN's and IDENTITY_MERGE's checks run their handlers on the
//!   identity world, and CONTROL_DUE's `control::lapse_reason`: a refusal
//!   is held exactly, a pass to any outcome but the champions' two
//!   refusals;
//! - a session key signs as keyType 1 with authRef keccak256("a grant"),
//!   with its SessionKey and KEY grant written before it signs, ACTIVE,
//!   the grant listing the record's `grantOps` (its own operation where
//!   it names none); a record is a session key's by its `session` flag
//!   alone, and a record whose name says "session key" must carry it;
//! - the body-signature rule's records run by their `openSet`. Rule
//!   version 17's run through the pipeline (ORDER_FILL from its record's
//!   body bytes), except a rule-only record, which runs as the generator
//!   runs it: its operation signed by its signer alone at principal zero,
//!   with a signature by `bodySigner`'s wallet in body field `bodyField`,
//!   through step 9's champion rules alone (`champions::of_tx` and
//!   `champions::signer_rule_in_order`). The tier 1 records, a signed
//!   order no rule version opens, are not replayed; no other set's are
//!   skipped;
//! - below rule version 17 the three operations fail step 1, so they
//!   reach no class: the classes' rows at rule versions 15 and 16 are held
//!   to that refusal.
//!
//! Run with `--show-output` to see each section's count.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::sync::OnceLock;

use chain_exec::handlers::{self, Cx};
use chain_exec::ratings::{lists, RatingKey};
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, put, AccountPolicy, AddressBinding, Balance, BoundAt, Capability, Champion, ChampionAt, ChampionScan,
    ChampionStore, ControlChange, IdentityImport, MergeWorkKeyed, Meta, Principal, Rating, RatingScan, SessionKey,
};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{champions, levels, tx, Block, EntryOrdinal, Env, Fail, Params, Signer, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::records::{self, RecordError};
use chain_state::state::{Overlay, StateView, StateWrite};
use chain_state::State;
use chain_tx::ai_channels::{ChannelClaim, ChannelCloseCoop};
use chain_tx::ai_ops::{ServingGrant, ServingGrantPost};
use chain_tx::champions::{self as ch, ChampionCreate, ChampionUpdate, Freeze, StoreRootSet};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, Admitted, SignedTx, CHANGE_JOIN, CHANGE_REMOVE};
use chain_tx::hash::{address_word, hex, keccak256, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SPONSOR};
use chain_tx::market_ops::Open;
use chain_tx::merges::IdentityMerge;
use chain_tx::ops::{
    self, BalanceTransfer, IdentityJoin, Op, PolicyCancel, RatingSet, CANCEL_RECOVERY, RECIPIENT_ADDRESS,
    TARGET_PRINCIPAL,
};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules::{self as wr, EscrowRead, Path, WalletOp, WalletPolicy, WalletState, ROLE_NEW_SIGNER};
use chain_tx::work::champions::{CHECKS, CHECKS_ZERO, PASS_UNIT};
use serde_json::Value as Json;

const DAY: u64 = 86_400_000;
const HOUR: u64 = 3_600_000;
const MINUTE: u64 = 60_000;
/// The generator's first block: Fri 11 Dec 2026 10:00 UTC.
const T0: u64 = 20_798 * DAY + 10 * HOUR;
const E18: u128 = 1_000_000_000_000_000_000;
const MAX_FEE: u128 = E18 / 2;
/// The generator's maxWork where a record names none.
const MODEL_MAX_WORK: u64 = 10_000_000;
/// The generator's first height; each transaction is one more.
const HEIGHT0: u64 = 9_000;
const LABELS: [&str; 11] = ["A", "C", "D", "E", "F", "K", "L", "M", "N", "P", "Q"];
const RATERS: [&str; 5] = ["A", "C", "D", "E", "F"];
const RATER_TDH: u64 = 1_000_000;
/// The REP category the replay's ratings name.
const CATEGORY: &str = "Champions";
/// A wallet bound to nobody.
const FRESH: [u8; 20] = [0x77; 20];
const CHAMPION_FIELDS: [&str; 8] =
    ["founder", "charterHash", "dailyOutCap", "outDay", "outToday", "paused", "frozenSinceMs", "clearAtMs"];
/// secp256k1's group order less one.
const N_LESS_1: B32 = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
];

// ------------------------------------------------------------- the file

fn file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-champions.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn b32(v: &Json) -> B32 {
    x(v).try_into().unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

/// An amount the file writes as a JSON integer: its digits where they
/// parse whole, else the float serde_json reads past 2^64, exact for every
/// amount the file holds; 2^128 - 1 reads as 2^128.
fn big(v: &Json) -> u128 {
    if let Some(x) = v.as_u64() {
        return u128::from(x);
    }
    if let Ok(x) = v.to_string().parse::<u128>() {
        return x;
    }
    let f = v.as_f64().unwrap_or_else(|| panic!("not an amount: {v}"));
    if f >= 2f64.powi(128) {
        return u128::MAX;
    }
    assert!(f.fract() == 0.0 && f < 2f64.powi(100), "an amount past an exact float: {v}");
    f as u128
}

fn code_hex(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

fn len(v: &Json) -> usize {
    v.as_array().map_or(0, Vec::len)
}

fn net() -> B32 {
    b32(&file()["networkId"])
}

/// The section's count and its differences from the file, which fail it.
fn report(section: &str, count: usize, misses: &[String]) {
    println!("{section}: {count} replayed, {} differ", misses.len());
    assert!(misses.is_empty(), "{section}: {} differ from the file:\n{}", misses.len(), misses.join("\n"));
}

fn same(misses: &mut Vec<String>, what: &str, got: impl Display, want: impl Display) {
    let (got, want) = (got.to_string(), want.to_string());
    if got != want {
        misses.push(format!("{what}: {got}, the file {want}"));
    }
}

// ----------------------------------------------- the generator's people

/// keccak256("6529 champions test key " || label) mod (n - 1), plus 1.
fn key_of(label: &str) -> B32 {
    let h = keccak256(format!("6529 champions test key {label}").as_bytes());
    let mut k = if h >= N_LESS_1 { less(&h, &N_LESS_1) } else { h };
    for b in k.iter_mut().rev() {
        let (v, over) = b.overflowing_add(1);
        *b = v;
        if !over {
            break;
        }
    }
    k
}

/// `a - b`, big-endian, for `a` at least `b`.
fn less(a: &B32, b: &B32) -> B32 {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for ((o, ai), bi) in out.iter_mut().zip(a.iter()).zip(b.iter()).rev() {
        let need = u16::from(*bi) + borrow;
        let have = u16::from(*ai);
        borrow = u16::from(have < need);
        *o = u8::try_from(have + 256 * borrow - need).unwrap();
    }
    out
}

fn wallet(label: &str) -> Wallet {
    Wallet::from_secret(key_of(label))
}

fn addr(label: &str) -> [u8; 20] {
    wallet(label).address()
}

fn pid(label: &str) -> B32 {
    keccak256(format!("6529 champions test identity {label}").as_bytes())
}

/// The label of the person whose id `id` gives.
fn label_of(id: &Json) -> &'static str {
    LABELS.into_iter().find(|lb| hex(&pid(lb)) == s(id)).unwrap_or_else(|| panic!("no person's id: {id}"))
}

/// The identity a wallet's label is bound to: M2 is M's second wallet.
fn identity_of(label: &str) -> &str {
    if label == "M2" {
        "M"
    } else {
        label
    }
}

fn grant_id() -> B32 {
    keccak256(b"a grant")
}

fn category() -> B32 {
    chain_tx::ids::category_id(CATEGORY)
}

// ------------------------------------------------------------- the bodies

fn charter_of(version: u8) -> B32 {
    keccak256(format!("charter of the test champion, version {version}").as_bytes())
}

/// The generator's `create_body`: `champion` marked by `founder`, the
/// consent signed by `consent_by`'s wallet over charter 1 and a cap of 50.
fn create_body(champion: &str, consent_by: &str, founder: &str) -> ChampionCreate {
    let (c, charter, cap) = (pid(champion), charter_of(1), 50 * E18);
    let digest = ch::consent_digest(&net(), &c, &pid(founder), &charter, cap).unwrap();
    ChampionCreate {
        champion: c,
        charter_hash: charter,
        daily_out_cap: cap,
        consent: wallet(consent_by).sign(&digest).to_vec(),
    }
}

fn create(champion: &str, consent_by: &str) -> Op {
    Op::ChampionCreate(create_body(champion, consent_by, "A"))
}

/// ORDER_FILL from a record's body bytes, as the schema reads them.
fn order_fill(body: &Json) -> Op {
    let r = registry();
    let name = format!("{}Body", r.primary_type(ops::code::ORDER_FILL, 1).expect("ORDER_FILL's primary type"));
    let v = r.decode_body(&name, &mut Reader::new(&x(body))).unwrap();
    let op = Op::from_value(ops::code::ORDER_FILL, &v).expect("ORDER_FILL from its fields");
    let ty = Ty::Struct(r.struct_names().find(|n| *n == name).expect("ORDER_FILL's body struct"));
    assert_eq!(r.encode_vec(&ty, &op.to_value()).unwrap(), x(body), "the body that runs is the record's bytes");
    op
}

/// A rule-only record's operation: its defaults, with `sig` in body field
/// `field`, the one the record names.
fn signed_in_body(name: &str, op: &str, field: u64, sig: Vec<u8>, signer: &str) -> Op {
    match (op, field) {
        ("CHANNEL_CLAIM", 7) => Op::ChannelClaim(ChannelClaim { signature: sig, ..ChannelClaim::default() }),
        ("CHANNEL_CLOSE_COOP", 3) => {
            Op::ChannelCloseCoop(ChannelCloseCoop { payer_sig: sig, ..ChannelCloseCoop::default() })
        }
        ("CHANNEL_CLOSE_COOP", 4) => {
            Op::ChannelCloseCoop(ChannelCloseCoop { provider_sig: sig, ..ChannelCloseCoop::default() })
        }
        ("SERVING_GRANT", 9) => Op::ServingGrant(ServingGrant::Post(ServingGrantPost {
            account: addr(signer),
            signature: sig,
            ..ServingGrantPost::default()
        })),
        (op, field) => panic!("{name}: no body for {op} with a signature in field {field}"),
    }
}

fn cid(label: &str) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend(keccak256(label.as_bytes()));
    c
}

fn store(store: u8, flags: u8, version: u32, label: &str, size_bytes: u64) -> StoreRootSet {
    StoreRootSet { store, flags, version, cid: cid(label), size_bytes }
}

fn update(champion: &str, fields: u8, charter_hash: B32, daily_out_cap: u128, paused: u8) -> ChampionUpdate {
    ChampionUpdate { champion: pid(champion), fields, charter_hash, daily_out_cap, paused }
}

fn pause() -> Op {
    Op::ChampionUpdate(update("K", ch::UPDATE_PAUSED, ZERO32, 0, 1))
}

fn member(a: &[u8; 20]) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// A first POLICY_SET at opVersion 2 whose members are `new_signers`, then
/// wallets of no one up to three; two of three for every rule but
/// EVERYDAY, member 0's.
fn policy_set(new_signers: &[String]) -> Op {
    let others = [Wallet::from_seed(b"champions vectors: member 1"), Wallet::from_seed(b"champions vectors: member 2")];
    let mut members: Vec<PolicyMember> = new_signers.iter().map(|x| member(&addr(x))).collect();
    let room = 3 - members.len();
    members.extend(others.iter().take(room).map(|w| member(&w.address())));
    let two_of_three = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
    Op::PolicySet2(WalletPolicy::from_rules(
        members,
        vec![
            (class::MONEY, two_of_three()),
            (class::POLICY, two_of_three()),
            (class::RECOVERY, two_of_three()),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, two_of_three()),
        ],
        100 * E18,
        7,
    ))
}

/// The generator's default wallet policy: P the everyday key, B the
/// recovery code, H a helper.
fn default_policy(p: &[u8; 20], b: &[u8; 20], h: &[u8; 20]) -> WalletPolicy {
    let all = |inputs: &[u8]| PolicyNode::new(node::ALL, inputs.to_vec(), vec![]);
    let any = |inputs: &[u8]| PolicyNode::new(node::ANY, inputs.to_vec(), vec![]);
    let helper = PolicyMember { kind: MEMBER_HELPER, id: address_word(h) };
    WalletPolicy::from_rules(
        vec![member(p), member(b), helper],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * E18,
        7,
    )
}

fn op_name(op: &Op) -> &'static str {
    match op {
        Op::ChampionCreate(_) => "CHAMPION_CREATE",
        Op::StoreRootSet(_) => "STORE_ROOT_SET",
        Op::ChampionUpdate(_) => "CHAMPION_UPDATE",
        Op::BalanceTransfer(_) => "BALANCE_TRANSFER",
        Op::RatingSet(_) => "RATING_SET",
        Op::IdentityJoin(_) => "IDENTITY_JOIN",
        Op::IdentityMerge(_) => "IDENTITY_MERGE",
        Op::PolicySet2(_) => "POLICY_SET",
        Op::OrderFill(_) => "ORDER_FILL",
        _ => "another operation",
    }
}

/// The operations a session key's grant lists: the transaction's own,
/// which each of the record's `grantOps` must name.
fn grant_ops(sp: &Spec, op: &Op) -> Vec<u16> {
    for g in &sp.grant_ops {
        assert_eq!(g.as_str(), op_name(op), "grantOps names {g}, which the replay gives no code");
    }
    vec![op.code()]
}

/// The rule set before rule version 17: row 16's definition, which runs
/// none of the three.
fn rules_before_17() -> Rules {
    let mut before = Rules::champions_preview(net());
    before.define(chain_tx::versions::definition(chain_tx::champions::RULE_VERSION - 1).unwrap());
    before
}

/// A header signed by `signer` alone at `principal`, at the first block.
fn plain_header(rules: &Rules, rv: u32, principal: B32, signer: &Wallet) -> TxHeader {
    TxHeader {
        rule_version: rv,
        principal,
        key_type: 1,
        key_id: signer.key_id(),
        not_before: T0 - 1_000,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: MAX_FEE,
        max_work: rules.max_tx_work,
        ..TxHeader::default()
    }
}

fn signed_by(rules: &Rules, header: TxHeader, op: &Op, signer: &Wallet) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![signer.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 6 on `op` at `principal`, signed by `signer` alone.
fn admit(rules: &Rules, rv: u32, principal: B32, signer: &Wallet, op: &Op) -> Result<Admitted, Reject> {
    let raw = signed_by(rules, plain_header(rules, rv, principal, signer), op, signer);
    envelope::admit(&raw, rules)
}

/// R's case from the freeze before and after: 1 a freeze starts, 2 a wait
/// is reset, 3 a wait starts, 0 nothing.
fn case_of(before: Freeze, after: Freeze) -> u8 {
    if after == before {
        0
    } else if after.frozen_since_ms != before.frozen_since_ms {
        1
    } else if after.clear_at_ms == 0 {
        2
    } else {
        3
    }
}

// --------------------------------------------------------- a transaction

/// Who signs a transaction, and in what roles, as its record names them.
struct Spec {
    signer: String,
    principal: Option<String>,
    cosigners: Vec<String>,
    sponsor: Option<String>,
    joiner: Option<String>,
    merge_sources: Vec<String>,
    new_signers: Vec<String>,
    max_work: Option<u64>,
    session: bool,
    grant_ops: Vec<String>,
}

impl Spec {
    fn of(rec: &Json) -> Spec {
        let list = |k: &str| -> Vec<String> {
            rec.get(k)
                .and_then(Json::as_array)
                .map_or_else(Vec::new, |xs| xs.iter().map(|x| s(x).to_string()).collect())
        };
        let one = |k: &str| rec.get(k).and_then(Json::as_str).map(str::to_string);
        let principal = s(&rec["principal"]);
        let (name, session) = (s(&rec["name"]), rec.get("session").and_then(Json::as_bool).unwrap_or(false));
        assert!(session || !name.contains("session key"), "{name}: a session key's record without its flag");
        Spec {
            signer: s(&rec["signer"]).to_string(),
            principal: (principal != "zero").then(|| principal.to_string()),
            cosigners: list("cosigners"),
            sponsor: one("sponsor"),
            joiner: one("joiner"),
            merge_sources: list("mergeSources"),
            new_signers: list("newSigners"),
            max_work: rec.get("maxWork").and_then(Json::as_u64),
            session,
            grant_ops: list("grantOps"),
        }
    }

    fn alone(signer: &str, principal: &str) -> Spec {
        Spec {
            signer: signer.to_string(),
            principal: Some(principal.to_string()),
            cosigners: vec![],
            sponsor: None,
            joiner: None,
            merge_sources: vec![],
            new_signers: vec![],
            max_work: None,
            session: false,
            grant_ops: vec![],
        }
    }

    fn principal_id(&self) -> B32 {
        self.principal.as_deref().map_or(ZERO32, pid)
    }

    fn auth_ref(&self) -> B32 {
        if self.session {
            grant_id()
        } else {
            ZERO32
        }
    }

    fn fee_mode(&self) -> u8 {
        if self.sponsor.is_some() {
            2
        } else {
            3
        }
    }
}

/// What a transaction came to: refused at stage 6 (steps 1 to 6) or 9 with
/// a code and detail; executed with its handler's; admitted, for fee mode
/// 2, which runs no further here; or stopped.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    Refused(u8, u16, u32),
    Executed(u16, u32),
    Admitted,
    Stopped(String),
}

fn want_of(rec: &Json) -> Got {
    let (code, detail) = (u16::try_from(n(&rec["code"])).unwrap(), u32::try_from(n(&rec["detail"])).unwrap());
    match rec["admitted"].as_bool() {
        Some(true) => Got::Executed(code, detail),
        Some(false) => Got::Refused(if n(&rec["refusedAtStep"]) <= 6 { 6 } else { 9 }, code, detail),
        None => panic!("{}: a record with no outcome", s(&rec["name"])),
    }
}

// ------------------------------------------------------------- the world

struct World {
    st: State,
    held: HeldLists,
    rules: Rules,
    /// The header's rule version.
    rv: u32,
    now: u64,
    height: u64,
    /// A champion's TDH on a day, by its label; absent 0.
    caps: BTreeMap<(String, u32), u64>,
    log: Vec<Json>,
    next: usize,
    misses: Vec<String>,
}

impl World {
    /// The generator's world at header rule version `rv`, its log `log`,
    /// with `caps0` on the first day.
    fn new(log: &Json, rv: u32, caps0: &[(&str, u64)]) -> World {
        let rules = if rv >= ch::RULE_VERSION { Rules::champions_preview(net()) } else { rules_before_17() };
        let day0 = ch::utc_day(T0);
        let mut w = World {
            st: State::new(),
            held: HeldLists::new(),
            rules,
            rv,
            now: T0,
            height: HEIGHT0,
            caps: caps0.iter().map(|(lb, c)| ((lb.to_string(), day0), *c)).collect(),
            log: log.as_array().cloned().unwrap_or_default(),
            next: 0,
            misses: vec![],
        };
        let currency = w.rules.currency_asset;
        for lb in LABELS {
            if lb == "P" {
                champions::prove(&mut w.st, &addr(lb)).unwrap();
                continue;
            }
            let id = pid(lb);
            let second = (lb == "M").then_some("M2");
            let wallets: Vec<&str> = std::iter::once(lb).chain(second).collect();
            let pr = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                created_height: 1,
                anchor: addr(lb),
                wallets: u8::try_from(wallets.len()).unwrap(),
                ..Principal::default()
            };
            put(&mut w.st, &keys::principal(&id), &pr).unwrap();
            for (i, x) in wallets.iter().enumerate() {
                let (a, index) = (addr(x), u8::try_from(i).unwrap());
                put(&mut w.st, &keys::bound_at(&id, index), &BoundAt { address: a }).unwrap();
                let b = AddressBinding { principal_id: id, via: 8, cid: ZERO32, bound_cycle: 0, index };
                put(&mut w.st, &keys::address_binding(&a), &b).unwrap();
                if lb != "N" {
                    champions::prove(&mut w.st, &a).unwrap();
                }
                let k = keys::balance(HolderKind::Address, &address_word(&a), &currency);
                put(&mut w.st, &k, &Balance { amount: 200 * E18 }).unwrap();
            }
            if lb == "K" {
                let k = keys::balance(HolderKind::Principal, &id, &currency);
                put(&mut w.st, &k, &Balance { amount: 5 * E18 }).unwrap();
            }
        }
        let scan = RatingScan { finished_day: day0, ..RatingScan::default() };
        put(&mut w.st, &keys::rating_scan(), &scan).unwrap();
        let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 1, done_height: 1 };
        put(&mut w.st, &keys::identity_import(), &done).unwrap();
        w.open_day(day0);
        w
    }

    /// TDH day `day`'s lists, the raters' and the champions' caps, and Meta
    /// naming it.
    fn open_day(&mut self, day: u32) {
        let leaf = |w: [u8; 20], tdh: u64| {
            let mut cid = [0xc0; 32];
            cid[..20].copy_from_slice(&w);
            TdhLeaf { wallet: w, cid, identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
        };
        let mut leaves: Vec<TdhLeaf> = RATERS.iter().map(|lb| leaf(addr(lb), RATER_TDH)).collect();
        for ((lb, d), c) in &self.caps {
            if *d == day && *c > 0 {
                leaves.push(leaf(addr(lb), *c));
            }
        }
        leaves.sort_by_key(|l| l.wallet);
        let d = self.held.insert_lists(day, Lists { leaves, ..Lists::default() }).unwrap();
        put(&mut self.st, &keys::tdh_day(day), &d.tdh_day()).unwrap();
        put(&mut self.st, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    }

    fn day(&self) -> u32 {
        typed::get::<Meta, _>(&self.st, &keys::meta()).unwrap().tdh_cycle_current
    }

    fn champion(&self, c: &B32) -> Champion {
        typed::get::<Champion, _>(&self.st, &keys::champion(c)).unwrap()
    }

    fn balance(&self, kind: HolderKind, holder: &B32) -> u128 {
        let k = keys::balance(kind, holder, &self.rules.currency_asset);
        typed::get::<Balance, _>(&self.st, &k).unwrap().amount
    }

    fn raw(&self, key: &[u8]) -> Vec<u8> {
        StateView::get(&self.st, key).unwrap().unwrap_or_default()
    }

    fn version(&self, key: &[u8]) -> u16 {
        records::schema_version_of(&self.raw(key)).unwrap_or(0)
    }

    fn transfer(&self, amount: u128, to: &str) -> Op {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: self.rules.currency_asset,
            amount,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&addr(to)),
            memo: ZERO32,
        })
    }

    /// A BALANCE_TRANSFER record's operation: its body's `amount` to its
    /// body's `to`, else the generator's, 1 to E.
    fn transfer_of(&self, rec: &Json) -> Op {
        match rec.get("body") {
            Some(body) => self.transfer(u128::from(n(&body["amount"])), s(&body["to"])),
            None => self.transfer(E18, "E"),
        }
    }

    /// A RATING_SET record's operation: its principal's rating of its
    /// body's `target` at its body's `value`.
    fn rating_of(&self, rec: &Json) -> Op {
        let body = rec.get("body").unwrap_or_else(|| panic!("{}: a RATING_SET with no body", s(&rec["name"])));
        let value = body["value"].as_i64().unwrap_or_else(|| panic!("not a value: {}", body["value"]));
        self.rating(s(&rec["principal"]), s(&body["target"]), value)
    }

    /// `rater`'s REP rating of `target` in the replay's category, naming
    /// the version state holds.
    fn rating(&self, rater: &str, target: &str, value: i64) -> Op {
        let (r, t, c) = (pid(rater), pid(target), category());
        let k = keys::rating(&r, lists::REP, TARGET_PRINCIPAL, &t, &c);
        let prior_version = typed::get::<Rating, _>(&self.st, &k).unwrap().updated_height;
        Op::RatingSet(RatingSet {
            matter: lists::REP,
            target_kind: TARGET_PRINCIPAL,
            target: t,
            category: c,
            category_name: CATEGORY.to_string(),
            value,
            prior_version,
        })
    }

    /// The next record, whose name starts with `prefix`, at the replay's
    /// block time.
    fn take(&mut self, prefix: &str) -> Json {
        let i = self.next;
        let rec = self.log.get(i).cloned().unwrap_or_else(|| panic!("record {i}: none left for {prefix:?}"));
        self.next += 1;
        let name = s(&rec["name"]);
        assert!(name.starts_with(prefix), "record {i}: {name:?}, where the replay has {prefix:?}");
        assert_eq!(n(&rec["timeMs"]), self.now, "{name}: the block time");
        rec
    }

    /// A session key's SessionKey and its KEY grant for `op`.
    fn session(&mut self, sp: &Spec, op: &Op) {
        let (p, key_id, grant) = (sp.principal_id(), wallet(&sp.signer).key_id(), grant_id());
        let k = SessionKey {
            key_type: 1,
            grant_id: grant,
            status: SessionKey::ACTIVE,
            added_height: 1,
            ..SessionKey::default()
        };
        put(&mut self.st, &keys::session_key(&p, &key_id), &k).unwrap();
        let g = Capability {
            grantor: p,
            grantee_kind: ops::GRANTEE_KEY,
            grantee: key_id,
            ops: grant_ops(sp, op),
            status: Capability::ACTIVE,
            expires_at: self.now + DAY,
            ..Capability::default()
        };
        put(&mut self.st, &keys::capability(&grant), &g).unwrap();
    }

    /// The generator's txId: its header, nonce 0 and no window.
    fn model_tx_id(&self, sp: &Spec, op: &Op, max_fee: u128) -> B32 {
        let header = TxHeader {
            rule_version: self.rv,
            principal: sp.principal_id(),
            key_type: 1,
            key_id: wallet(&sp.signer).key_id(),
            auth_ref: sp.auth_ref(),
            fee_mode: sp.fee_mode(),
            max_fee,
            max_work: sp.max_work.unwrap_or(MODEL_MAX_WORK),
            ..TxHeader::default()
        };
        let tx = SignedTx {
            network_id: net(),
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        tx.tx_id().unwrap()
    }

    /// The bytes that run: entry 0, then a mode-2 sponsor's approval or a
    /// JOINER's entry, the co-signers, the MERGE_SOURCE entries and the
    /// NEW_SIGNER entries, in the record's order.
    fn signed(&self, sp: &Spec, op: &Op, max_fee: u128) -> Vec<u8> {
        let (signer, principal) = (wallet(&sp.signer), sp.principal_id());
        let key_id = signer.key_id();
        let header = TxHeader {
            rule_version: self.rv,
            principal,
            key_type: 1,
            key_id,
            auth_ref: sp.auth_ref(),
            nonce: chain_exec::nonce::expected(&self.st, &principal, &key_id, 0).unwrap(),
            not_before: self.now.saturating_sub(1_000),
            expires_at: self.now + 60_000,
            fee_mode: sp.fee_mode(),
            sponsor_ref: sp.sponsor.as_deref().map_or(ZERO32, |x| wallet(x).key_id()),
            max_fee,
            max_work: sp.max_work.unwrap_or(self.rules.max_tx_work),
            ..TxHeader::default()
        };
        let mut tx = SignedTx {
            network_id: self.rules.network_id,
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        let as_role = |role: u8, x: &str| SigEntry { role, ..wallet(x).entry(&id) };
        let mut sigs = vec![signer.entry(&id)];
        if let Some(x) = sp.sponsor.as_deref() {
            let digest = chain_tx::sponsor::approval_digest(&self.rules.network_id, &id, max_fee);
            sigs.push(SigEntry {
                role: ROLE_SPONSOR,
                key_type: 1,
                sig: wallet(x).sign(&digest).to_vec(),
                proof: vec![],
            });
        }
        sigs.extend(sp.joiner.as_deref().map(|x| as_role(ROLE_JOINER, x)));
        sigs.extend(sp.cosigners.iter().map(|x| as_role(ROLE_COSIGNER, x.as_str())));
        sigs.extend(sp.merge_sources.iter().map(|x| as_role(ROLE_MERGE_SOURCE, x.as_str())));
        sigs.extend(sp.new_signers.iter().map(|x| as_role(ROLE_NEW_SIGNER, x.as_str())));
        tx.signatures = sigs;
        tx.encode().unwrap()
    }

    /// One transaction at the next height and the block's time; an
    /// executed one's writes apply.
    fn run(&mut self, sp: &Spec, op: &Op, max_fee: u128) -> Got {
        self.height += 1;
        if sp.session {
            self.session(sp, op);
        }
        let raw = self.signed(sp, op, max_fee);
        let block = Block { height: self.height, time_ms: self.now };
        if let Err(r) = envelope::admit(&raw, &self.rules) {
            return Got::Refused(6, r.code, r.detail);
        }
        let (a, signers) = match tx::admit_signed_at(&self.st, &raw, &self.rules, &block, &Native) {
            Ok(ok) => ok,
            Err(Fail::Rule(r)) => return Got::Refused(9, r.code, r.detail),
            Err(Fail::Stop(e)) => return Got::Stopped(format!("in admission: {e:?}")),
        };
        if a.tx.header.fee_mode == 2 {
            return Got::Admitted;
        }
        let params = Params::new(self.rules.clone());
        let ordinal = EntryOrdinal::new();
        let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &ordinal };
        match tx::execute_signed(&self.st, &env, &a, &signers.cosigners) {
            Ok(TxOutcome::Inadmissible(r)) => Got::Refused(9, r.code, r.detail),
            Ok(TxOutcome::Executed(e)) => {
                self.st.apply(&e.diff).unwrap();
                Got::Executed(e.code, e.detail)
            }
            Err(e) => Got::Stopped(format!("in execution: {e:?}")),
        }
    }

    fn tx(&mut self, prefix: &str, op: Op) {
        self.tx_fee(prefix, op, MAX_FEE);
    }

    /// The next record's transaction, `op` at `max_fee`, held to the
    /// record: its txId, its outcome and its `after`.
    fn tx_fee(&mut self, prefix: &str, op: Op, max_fee: u128) {
        let rec = self.take(prefix);
        let name = s(&rec["name"]).to_string();
        let sp = Spec::of(&rec);
        let theirs = s(&rec["op"]);
        let ptdh_rate = theirs == "PTDH_RATE" && matches!(op, Op::RatingSet(_));
        assert!(theirs == op_name(&op) || ptdh_rate, "{name}: the file's {theirs}, the replay's {}", op_name(&op));
        if let Some(want) = rec.get("txId") {
            let got = hex(&self.model_tx_id(&sp, &op, max_fee));
            same(&mut self.misses, &format!("{name}: txId"), got, s(want));
        }
        let got = self.run(&sp, &op, max_fee);
        let want = want_of(&rec);
        let held = got == want || (got == Got::Admitted && want == Got::Executed(0, 0));
        if !held {
            self.misses.push(format!("{name}: {got:?}, the file {want:?}"));
        }
        if let Some(by) = rec.get("frozenBy") {
            // Which part refused: the champion's record frozen at the
            // block's time, read first, or the live score alone.
            let c = self.champion(&pid(identity_of(&sp.signer)));
            let mine = if c.frozen_at(self.now) { "record" } else { "score" };
            same(&mut self.misses, &format!("{name}: frozenBy"), mine, s(by));
        }
        if let Some(after) = rec.get("after") {
            self.watch(&name, after);
        }
    }

    /// A rule-only record, run as the generator runs it: no steps 1 to 8
    /// and no handler. Its operation, signed by its signer alone at
    /// principal zero, carries a signature by `bodySigner`'s wallet, a
    /// champion's, in body field `bodyField`; rule version 17 runs it, the
    /// transaction is no champion's, and step 9's champion rules pass it.
    fn rule_only(&mut self, prefix: &str) {
        let rec = self.take(prefix);
        let name = s(&rec["name"]).to_string();
        assert_eq!(rec["passesStep9"].as_bool(), Some(true), "{name}: a rule-only record that passes");
        let sp = Spec::of(&rec);
        assert!(sp.principal.is_none() && sp.cosigners.is_empty(), "{name}: its signer alone at principal zero");
        let body_signer = s(&rec["bodySigner"]);
        let sig = wallet(body_signer).sign(&keccak256(name.as_bytes())).to_vec();
        let op = signed_in_body(&name, s(&rec["op"]), n(&rec["bodyField"]), sig, body_signer);
        let signer = wallet(&sp.signer);
        let mut tx = SignedTx {
            network_id: self.rules.network_id,
            header: plain_header(&self.rules, self.rv, ZERO32, &signer),
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let tx_id = tx.tx_id().unwrap();
        tx.signatures = vec![signer.entry(&tx_id)];
        let size = tx.encode().unwrap().len();
        let a = Admitted { tx, op, tx_id, size };
        let runs = self.rules.runs(a.tx.op_type, a.tx.op_version);
        same(&mut self.misses, &format!("{name}: rule version 17 runs it"), runs, true);
        let champion_signs = champions::is_champion_wallet(&self.st, &addr(body_signer)).unwrap();
        same(&mut self.misses, &format!("{name}: {body_signer}'s wallet a champion's"), champion_signs, true);
        let whose = champions::of_tx(&self.st, &self.rules, &a).unwrap().map(|w| hex(&w.champion));
        same(&mut self.misses, &format!("{name}: the champion it is"), format!("{whose:?}"), "None");
        match champions::signer_rule_in_order(&self.st, &self.rules, &a, None, &[], &[], &[], self.now) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => self.misses.push(format!("{name}: step 9 refuses 0x{:04X} {}", r.code, r.detail)),
            Err(Fail::Stop(e)) => self.misses.push(format!("{name}: step 9 stops: {e:?}")),
        }
    }

    /// The values a record's `after` names, K's where it names a
    /// champion's.
    fn watch(&mut self, name: &str, after: &Json) {
        let (k, a) = (pid("K"), pid("A"));
        for (key, want) in after.as_object().unwrap() {
            let what = format!("{name}: {key}");
            match key.as_str() {
                "champion" => {
                    let c = self.champion(&k);
                    self.champion_eq(&what, &c, want);
                }
                "championScan" => self.scan_eq(&what, want),
                "repTotal" => {
                    let got = levels::rep(&self.st, &k).unwrap();
                    same(&mut self.misses, &what, got, want.as_i64().unwrap());
                }
                "tdh" => {
                    let got = levels::inputs_now(&self.st, &self.held, &k).unwrap().tdh;
                    same(&mut self.misses, &what, got, big(want));
                }
                "championWallet" => {
                    let got = self.balance(HolderKind::Address, &address_word(&addr("K")));
                    same(&mut self.misses, &what, got, big(want));
                }
                "leftover" => {
                    let got = self.balance(HolderKind::Principal, &k);
                    same(&mut self.misses, &what, got, big(want));
                }
                "principalVersion" => {
                    let got = self.version(&keys::principal(&k));
                    same(&mut self.misses, &what, got, n(want));
                }
                "founderVersion" => {
                    let got = self.version(&keys::principal(&a));
                    same(&mut self.misses, &what, got, n(want));
                }
                "founderFlags" => {
                    let got = typed::get::<Principal, _>(&self.st, &keys::principal(&a)).unwrap().flags;
                    same(&mut self.misses, &what, got, n(want));
                }
                "receivable" | "receivableN" => {
                    let w = addr(if key == "receivable" { "K" } else { "N" });
                    let got = hex(&self.raw(&keys::receivable(&w)));
                    let flags = u8::try_from(n(&want["flags"])).unwrap();
                    same(&mut self.misses, &what, got, hex(&[0x09, 0x04, 0x00, 0x02, flags]));
                }
                field if CHAMPION_FIELDS.contains(&field) => {}
                other => panic!("{name}: an after-value the replay doesn't read, {other}"),
            }
        }
        if after.get("founder").is_some() {
            let c = self.champion(&k);
            self.champion_eq(name, &c, after);
        }
    }

    fn champion_eq(&mut self, what: &str, got: &Champion, want: &Json) {
        let fields = [
            ("founder", hex(&got.founder), s(&want["founder"]).to_string()),
            ("charterHash", hex(&got.charter_hash), s(&want["charterHash"]).to_string()),
            ("dailyOutCap", got.daily_out_cap.to_string(), big(&want["dailyOutCap"]).to_string()),
            ("outDay", got.out_day.to_string(), n(&want["outDay"]).to_string()),
            ("outToday", got.out_today.to_string(), big(&want["outToday"]).to_string()),
            ("paused", got.paused.to_string(), n(&want["paused"]).to_string()),
            ("frozenSinceMs", got.frozen_since_ms.to_string(), n(&want["frozenSinceMs"]).to_string()),
            ("clearAtMs", got.clear_at_ms.to_string(), n(&want["clearAtMs"]).to_string()),
        ];
        for (field, g, w) in fields {
            same(&mut self.misses, &format!("{what}.{field}"), g, w);
        }
    }

    fn scan_eq(&mut self, what: &str, want: &Json) {
        let sc = typed::get::<ChampionScan, _>(&self.st, &keys::champion_scan()).unwrap();
        let fields = [
            ("count", sc.count, n(&want["count"])),
            ("finishedDay", sc.finished_day, n(&want["finishedDay"])),
            ("next", sc.next, n(&want["next"])),
            ("scanDay", sc.scan_day, n(&want["scanDay"])),
        ];
        for (field, g, w) in fields {
            same(&mut self.misses, &format!("{what}.{field}"), g, w);
        }
    }

    fn finish_rating_scan(&mut self, day: u32) {
        let k = keys::rating_scan();
        let rs = typed::get::<RatingScan, _>(&self.st, &k).unwrap();
        put(&mut self.st, &k, &RatingScan { finished_day: day, ..rs }).unwrap();
    }

    /// TDH_DAILY_APPLY of `day`, with the champions' caps that day; its
    /// rating scan not yet finished.
    fn apply_day(&mut self, day: u32, caps: &[(&str, u64)]) {
        let rec = self.take(&format!("TDH day {day} applied"));
        assert_eq!(s(&rec["op"]), "TDH_DAILY_APPLY");
        assert_eq!(day, self.day() + 1, "a day applies after the one before it");
        for (lb, c) in caps {
            self.caps.insert((lb.to_string(), day), *c);
        }
        self.open_day(day);
    }

    /// The champion pass within `budget`: each unit's champion, in the
    /// order the pass takes them, and R's case for it.
    fn pass(&mut self, budget: u64) -> Vec<(B32, u8)> {
        let k = keys::champion_scan();
        let before = typed::get::<ChampionScan, _>(&self.st, &k).unwrap();
        let at: Vec<B32> = (0..before.count)
            .map(|i| typed::get::<ChampionAt, _>(&self.st, &keys::champion_at(i)).unwrap().champion)
            .collect();
        let freezes: Vec<Freeze> = at.iter().map(|c| self.champion(c).freeze()).collect();
        let used = champions::scan(&mut self.st, &self.held, budget, self.now).unwrap();
        let units = usize::try_from(used / PASS_UNIT).unwrap();
        let start = usize::try_from(if before.scan_day == 0 { before.count } else { before.next }).unwrap();
        assert!(units <= start, "a pass of {units} units from {start}");
        (1..=units)
            .map(|j| {
                let i = start - j;
                (at[i], case_of(freezes[i], self.champion(&at[i]).freeze()))
            })
            .collect()
    }

    /// TDH days from Meta's next to the block's UTC day, each with its
    /// rating scan and its champion pass.
    fn catch_up(&mut self) {
        let (first, last) = (self.day() + 1, ch::utc_day(self.now));
        let rec = self.take(&format!("TDH days {first} to {last} applied"));
        let mut cases = BTreeSet::new();
        for d in first..=last {
            self.open_day(d);
            self.finish_rating_scan(d);
            cases.extend(self.pass(2_000_000).into_iter().map(|(_, k)| k));
        }
        let name = s(&rec["name"]);
        let theirs = format!("R's cases {:?}", cases.into_iter().collect::<Vec<u8>>());
        if !name.ends_with(&theirs) {
            self.misses.push(format!("{name}: the passes gave {theirs}"));
        }
    }

    /// The next record's rating scan unit, as its record gives it: its
    /// `rater`'s rating of its `target` cut from `fromValue` to `toValue`.
    fn scan_unit(&mut self) {
        let rec = self.log.get(self.next).cloned().unwrap_or_else(|| panic!("no record left for a scan unit"));
        let name = s(&rec["name"]).to_string();
        assert_eq!(s(&rec["op"]), "rating scan unit", "{name}");
        let int = |k: &str| rec[k].as_i64().unwrap_or_else(|| panic!("{name}: no {k}"));
        let (from, to) = (int("fromValue"), int("toValue"));
        let old = self.scan_cut(s(&rec["rater"]), s(&rec["target"]), to);
        same(&mut self.misses, &format!("{name}: the rating before the cut"), old, from);
    }

    /// The rating scan's cut of `rater`'s rating of `target` to `value`;
    /// the rating before it.
    fn scan_cut(&mut self, rater: &str, target: &str, value: i64) -> i64 {
        let rec = self.take(&format!("the rating scan cuts {rater}'s rating of {target} from"));
        let name = s(&rec["name"]).to_string();
        let k = RatingKey {
            rater: pid(rater),
            matter: lists::REP,
            target_kind: TARGET_PRINCIPAL,
            target: pid(target),
            category: category(),
        };
        let via = typed::get::<Rating, _>(&self.st, &k.rating()).unwrap().via_grant;
        let old = lists::set(&mut self.st, &k, value, self.height, &via).unwrap();
        let mine = format!("the rating scan cuts {rater}'s rating of {target} from {old} to {value}");
        same(&mut self.misses, &format!("{name}: the cut"), mine, name.as_str());
        let got = levels::rep(&self.st, &pid(target)).unwrap();
        same(&mut self.misses, &format!("{name}: repTotal"), got, rec["repTotal"].as_i64().unwrap());
        old
    }

    /// A block's champion pass within `budget`, held to the record's units,
    /// ChampionScan and `after`.
    fn pass_block(&mut self, prefix: &str, budget: u64) {
        let rec = self.take(prefix);
        let name = s(&rec["name"]).to_string();
        assert_eq!(s(&rec["op"]), "champion pass");
        let units = self.pass(budget);
        let mine: Vec<String> = units.iter().map(|(c, k)| format!("{} {k}", hex(c))).collect();
        let theirs: Vec<String> = rec["units"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| format!("{} {}", s(&u["champion"]), n(&u["case"])))
            .collect();
        same(&mut self.misses, &format!("{name}: units"), mine.join(", "), theirs.join(", "));
        self.scan_eq(&format!("{name}: championScan"), &rec["championScan"]);
        if let Some(after) = rec.get("after") {
            self.watch(&name, after);
        }
    }

    fn stores_eq(&mut self, champion: &str, want: &Json) {
        for (i, w) in want.as_object().unwrap() {
            let k = keys::champion_store(&pid(champion), i.parse().unwrap());
            let got = typed::get::<ChampionStore, _>(&self.st, &k).unwrap();
            let what = format!("store {i} of {champion}");
            same(&mut self.misses, &format!("{what}: cid"), hex(&got.cid), s(&w["cid"]));
            same(&mut self.misses, &format!("{what}: flags"), got.flags, n(&w["flags"]));
            same(&mut self.misses, &format!("{what}: sizeBytes"), got.size_bytes, n(&w["sizeBytes"]));
            same(&mut self.misses, &format!("{what}: updatedMs"), got.updated_ms, n(&w["updatedMs"]));
            same(&mut self.misses, &format!("{what}: version"), got.version, n(&w["version"]));
        }
    }

    /// Runs a handler of IDENTITY_JOIN or IDENTITY_MERGE at `p`, signed by
    /// its wallet, under `params`, on a copy of the world.
    fn handler(&self, params: &Params, p: &str, op: &Op) -> Result<(), Fail> {
        let mut ov = Overlay::new(&self.st);
        let header = TxHeader {
            rule_version: params.rules.version,
            principal: pid(p),
            key_type: 1,
            key_id: wallet(p).key_id(),
            max_fee: MAX_FEE,
            max_work: params.rules.max_tx_work,
            ..TxHeader::default()
        };
        let (tx_id, signer) = (keccak256(b"an identity case"), Signer::Wallet { address: addr(p) });
        let block = Block { height: self.height + 1, time_ms: self.now };
        let ordinal = EntryOrdinal::new();
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params,
            tdh: &self.held,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &chain_exec::meter::UNMETERED,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: Some(addr(p)),
            signed: &[],
        };
        match op {
            Op::IdentityJoin(o) => handlers::membership::join(&mut ov, &cx, o),
            Op::IdentityMerge(o) => handlers::merges::merge(&mut ov, &cx, o),
            _ => panic!("an identity case is a join or a merge"),
        }
    }

    /// Every record replayed, and none differing.
    fn done(self, section: &str) {
        assert_eq!(self.next, self.log.len(), "{section}: records the replay didn't reach");
        report(section, self.log.len(), &self.misses);
    }
}

// ----------------------------------------------------------- the sections

/// The file's sections, its people and constants, and its count of checks,
/// printed.
#[test]
fn the_file() {
    let f = file();
    let keys_now: BTreeSet<&str> = f.as_object().unwrap().keys().map(String::as_str).collect();
    let sections: BTreeSet<&str> = [
        "about",
        "belowSeventeen",
        "body",
        "bodySignatures",
        "checks",
        "classes",
        "constants",
        "encodings",
        "identity",
        "laggedPass",
        "networkId",
        "persons",
        "prices",
        "rule",
        "ruleVersion",
        "sequence",
        "signers",
        "sizes",
        "stateRuPerByte",
        "step1",
        "step5",
        "step6",
        "types",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys_now, sections, "the file's sections");
    assert_eq!(n(&f["ruleVersion"]), u64::from(ch::RULE_VERSION));
    for lb in LABELS {
        let p = &f["persons"][lb];
        assert_eq!(s(&p["id"]), hex(&pid(lb)), "{lb}'s id");
        assert_eq!(s(&p["wallet"]), hex(&addr(lb)), "{lb}'s wallet");
    }
    let c = &f["constants"];
    assert_eq!(n(&c["UNFREEZE_WAIT_MS"]), ch::UNFREEZE_WAIT_MS);
    assert_eq!(n(&c["MAX_STORES"]), u64::from(ch::MAX_STORES));
    assert_eq!(n(&c["STORE_GAP_MS"]), ch::STORE_GAP_MS);
    assert_eq!(n(&c["dayMs"]), ch::DAY_MS);
    assert_eq!(big(&c["maxFee"]), MAX_FEE);
    // The checks' one row, rule version 17's: at principal zero and at a
    // shared account's principal the wallet's AddressBinding too.
    let row17 = serde_json::json!({ "17": { "c": CHECKS, "zero": CHECKS_ZERO, "shared": CHECKS_ZERO } });
    assert_eq!(f["prices"]["championChecksByRuleVersion"], row17, "the checks by rule version");
    let digest = ch::consent_digest(&net(), &pid("K"), &pid("A"), &charter_of(1), 50 * E18).unwrap();
    assert_eq!(s(&f["body"]["consentDigest"]), hex(&digest), "the consent's digest");
    // The generator's count: classes' pauseWithSoloStop is 1, the worked
    // encodings 4.
    let step6: usize = f["step6"].as_object().unwrap().values().map(len).sum();
    let id = &f["identity"];
    let count = len(&f["rule"])
        + step6
        + len(&f["checks"])
        + len(&f["signers"])
        + len(&f["bodySignatures"])
        + len(&id["join"])
        + len(&id["merge"])
        + len(&id["controlDue"])
        + len(&f["belowSeventeen"]["log"])
        + len(&f["sequence"]["log"])
        + len(&f["laggedPass"]["log"])
        + len(&f["step1"])
        + len(&f["step5"])
        + len(&f["classes"]["wallet"])
        + len(&f["classes"]["identity"])
        + 1
        + 4
        + len(&f["encodings"]["malformed"]);
    println!("vectors-champions.json: {count} checks, {} in the signer rule's records", len(&f["signers"]));
}

/// R's table: the record's freeze, the score's sign and the time.
#[test]
fn rule_r() {
    let rows = file()["rule"].as_array().unwrap();
    let mut misses = vec![];
    for r in rows {
        let before =
            Freeze { frozen_since_ms: n(&r["before"]["frozenSinceMs"]), clear_at_ms: n(&r["before"]["clearAtMs"]) };
        let after = before.step(r["s"].as_i64().unwrap() < 0, n(&r["t"]));
        let mine = (case_of(before, after), after.frozen_since_ms, after.clear_at_ms);
        let theirs =
            (u8::try_from(n(&r["rCase"])).unwrap(), n(&r["after"]["frozenSinceMs"]), n(&r["after"]["clearAtMs"]));
        same(&mut misses, s(&r["case"]), format!("{mine:?}"), format!("{theirs:?}"));
    }
    report("rule", rows.len(), &misses);
}

/// Step 1: the three fail 0x0107 before rule version 17.
#[test]
fn step_1() {
    let rows = file()["step1"].as_array().unwrap();
    let mut misses = vec![];
    for r in rows {
        let rv = u32::try_from(n(&r["ruleVersion"])).unwrap();
        let rules = if rv >= ch::RULE_VERSION { Rules::champions_preview(net()) } else { rules_before_17() };
        let got = match admit(&rules, rv, pid("A"), &wallet("A"), &create("K", "K")) {
            Ok(_) => (0, 0),
            Err(e) => (e.code, e.detail),
        };
        same(
            &mut misses,
            &format!("rule version {rv}"),
            format!("{got:?}"),
            format!("({}, {})", r["code"], r["detail"]),
        );
    }
    report("step1", rows.len(), &misses);
}

/// Step 5: wallet-only, and never principal zero.
#[test]
fn step_5() {
    let rows = file()["step5"].as_array().unwrap();
    let rules = Rules::champions_preview(net());
    let a = wallet("A");
    let mut misses = vec![];
    for r in rows {
        let case = s(&r["case"]);
        let mut header = plain_header(&rules, rules.version, pid("A"), &a);
        match case {
            "a session key" => header.auth_ref = [0x07; 32],
            "principal zero" => header.principal = ZERO32,
            "a bound wallet of p" => {}
            other => panic!("step 5: no case {other}"),
        }
        let raw = signed_by(&rules, header, &create("K", "K"), &a);
        let got = match envelope::admit(&raw, &rules) {
            Ok(_) => (0, 0),
            Err(e) => (e.code, e.detail),
        };
        let theirs = (n(&r["result"][0]), n(&r["result"][1]));
        same(&mut misses, case, format!("{got:?}"), format!("{theirs:?}"));
    }
    report("step5", rows.len(), &misses);
}

/// Step 6 on each body the record changes from the generator's.
#[test]
fn step_6() {
    let rules = Rules::champions_preview(net());
    let a = wallet("A");
    let mut misses = vec![];
    let sections = file()["step6"].as_object().unwrap();
    let count = sections.values().map(len).sum();
    for (which, rows) in sections {
        for r in rows.as_array().unwrap() {
            let change = r["change"].as_object().unwrap();
            let op = match which.as_str() {
                "CHAMPION_CREATE" => {
                    let mut b = create_body("K", "K", "A");
                    for (k, v) in change {
                        match k.as_str() {
                            "champion" => b.champion = b32(v),
                            "charterHash" => b.charter_hash = b32(v),
                            "dailyOutCap" => b.daily_out_cap = big(v),
                            "consent" => b.consent = x(v),
                            other => panic!("CHAMPION_CREATE has no {other}"),
                        }
                    }
                    Op::ChampionCreate(b)
                }
                "CHAMPION_UPDATE" => {
                    let mut b = update("K", ch::UPDATE_PAUSED, ZERO32, 0, 1);
                    for (k, v) in change {
                        match k.as_str() {
                            "champion" => b.champion = b32(v),
                            "fields" => b.fields = u8::try_from(n(v)).unwrap(),
                            "charterHash" => b.charter_hash = b32(v),
                            "dailyOutCap" => b.daily_out_cap = big(v),
                            "paused" => b.paused = u8::try_from(n(v)).unwrap(),
                            other => panic!("CHAMPION_UPDATE has no {other}"),
                        }
                    }
                    Op::ChampionUpdate(b)
                }
                "STORE_ROOT_SET" => {
                    let mut b = store(0, 0, 1, "notes v1", 2048);
                    for (k, v) in change {
                        match k.as_str() {
                            "store" => b.store = u8::try_from(n(v)).unwrap(),
                            "flags" => b.flags = u8::try_from(n(v)).unwrap(),
                            "version" => b.version = u32::try_from(n(v)).unwrap(),
                            "cid" => b.cid = x(v),
                            other => panic!("STORE_ROOT_SET has no {other}"),
                        }
                    }
                    Op::StoreRootSet(b)
                }
                other => panic!("step 6: no operation {other}"),
            };
            let got = match admit(&rules, rules.version, pid("A"), &a, &op) {
                Ok(_) => (0, 0),
                Err(e) => (e.code, e.detail),
            };
            let theirs = (n(&r["code"]), n(&r["detail"]));
            same(&mut misses, &format!("{which} {}", r["change"]), format!("{got:?}"), format!("{theirs:?}"));
        }
    }
    report("step6", count, &misses);
}

/// Each handler check in order, on a world where each earlier check passes.
#[test]
fn handler_checks() {
    let mut w = World::new(&file()["checks"], 17, &[]);
    let (k, q) = (pid("K"), pid("Q"));
    let held =
        Principal { status: Principal::HELD, ..typed::get::<Principal, _>(&w.st, &keys::principal(&q)).unwrap() };
    put(&mut w.st, &keys::principal(&q), &held).unwrap();
    let nobody = ChampionCreate { champion: keccak256(b"nobody"), ..create_body("K", "K", "A") };
    w.tx("CHAMPION_CREATE check 1: no Principal record", Op::ChampionCreate(nobody));
    w.tx("CHAMPION_CREATE check 1: a HELD identity", create("Q", "Q"));
    w.tx("CHAMPION_CREATE check 3: two wallets", create("M", "M"));
    w.tx("CHAMPION_CREATE check 4: the consent of another wallet", create("K", "C"));
    let other_charter = ChampionCreate { charter_hash: charter_of(2), ..create_body("K", "K", "A") };
    w.tx("CHAMPION_CREATE check 4: a consent over another charter", Op::ChampionCreate(other_charter));
    let mut v29 = create_body("K", "K", "A");
    v29.consent[64] = 29;
    w.tx("CHAMPION_CREATE check 4: a consent whose v is 29", Op::ChampionCreate(v29));
    // K's wallet with its own rules (1.29), the generator's default policy.
    let others = [Wallet::from_seed(b"checks: P"), Wallet::from_seed(b"checks: B"), Wallet::from_seed(b"checks: H")];
    let pol = default_policy(&others[0].address(), &others[1].address(), &others[2].address());
    wallet::put(&mut w.st, &addr("K"), &WalletRecord::first(pol), false).unwrap();
    w.tx("CHAMPION_CREATE check 4: K's wallet has its own rules", create("K", "K"));
    w.tx("CHAMPION_CREATE check 4: the policy is read before the consent", create("K", "C"));
    StateWrite::delete(&mut w.st, &wallet::key(&addr("K"))).unwrap();
    // An identity policy at K (1.9): K's wallet its one member.
    let one = vec![m(0)];
    let policy = Policy::from_rules(vec![member(&addr("K"))], vec![(class::MONEY, one.clone()), (class::POLICY, one)]);
    chain_exec::policy::put(&mut w.st, &k, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    w.tx("CHAMPION_CREATE check 4: K holds an identity policy", create("K", "K"));
    w.tx("CHAMPION_CREATE check 4: K's identity policy is read before the consent", create("K", "C"));
    StateWrite::delete(&mut w.st, &keys::account_policy(&k)).unwrap();
    // Check 5: K took another identity in, or a merge runs into K.
    let pk = typed::get::<Principal, _>(&w.st, &keys::principal(&k)).unwrap();
    let took = Principal { merged_from: vec![keccak256(b"taken in")], ..pk.clone() };
    put(&mut w.st, &keys::principal(&k), &took).unwrap();
    w.tx("CHAMPION_CREATE check 5: K's mergedFrom is not empty", create("K", "K"));
    w.tx("CHAMPION_CREATE check 5 after the consent: another wallet's", create("K", "C"));
    put(&mut w.st, &keys::principal(&k), &pk).unwrap();
    let work = MergeWorkKeyed {
        from: keccak256(b"merging away"),
        into: k,
        day: w.day(),
        stage: 2,
        ..MergeWorkKeyed::default()
    };
    put(&mut w.st, &keys::merge_work_of(&k), &work).unwrap();
    w.tx("CHAMPION_CREATE check 5: a merge runs into K", create("K", "K"));
    StateWrite::delete(&mut w.st, &keys::merge_work_of(&k)).unwrap();
    w.tx("CHAMPION_CREATE: K marked", create("K", "K"));
    w.tx("CHAMPION_CREATE check 2: already a champion", create("K", "K"));
    w.tx("CHAMPION_UPDATE check 1: no champion", Op::ChampionUpdate(update("L", ch::UPDATE_PAUSED, ZERO32, 0, 1)));
    w.tx("CHAMPION_UPDATE check 2: not the founder", pause());
    w.tx("STORE_ROOT_SET check 1: the principal is no champion", Op::StoreRootSet(store(0, 0, 1, "c v1", 1)));
    w.tx("STORE_ROOT_SET at no champion, maxWork at the bound", Op::StoreRootSet(store(0, 0, 1, "c v1", 1)));
    w.tx("STORE_ROOT_SET at no champion, maxWork 1 below the bound", Op::StoreRootSet(store(0, 0, 1, "c v1", 1)));
    w.tx("STORE_ROOT_SET at K, maxWork 1 below the bound", Op::StoreRootSet(store(0, 0, 1, "k v1", 1)));
    w.tx("STORE_ROOT_SET: a first root of version 2", Op::StoreRootSet(store(0, 0, 2, "k v2", 1)));
    w.tx("STORE_ROOT_SET: a first root", Op::StoreRootSet(store(0, 0, 1, "k v1", 1)));
    w.now += HOUR;
    w.tx("STORE_ROOT_SET check 2: other flags", Op::StoreRootSet(store(0, 1, 2, "k v2", 1)));
    w.tx("STORE_ROOT_SET check 3: a version not the last plus 1", Op::StoreRootSet(store(0, 0, 3, "k v3", 1)));
    w.now -= 1;
    w.tx("STORE_ROOT_SET check 4: a millisecond inside the hour", Op::StoreRootSet(store(0, 0, 2, "k v2", 1)));
    w.now += 1;
    w.tx("STORE_ROOT_SET at the hour", Op::StoreRootSet(store(0, 0, 2, "k v2", 1)));
    w.tx("STORE_ROOT_SET by a session key of K", Op::StoreRootSet(store(1, 0, 1, "k1 v1", 1)));
    // The rest as their records give them: a champion never frozen with
    // its score below zero. Ratings mark a champion at a score R freezes
    // nothing at; the rating scan, which runs no R, then takes the score
    // below zero, so the champion's record holds no freeze and only the
    // live score refuses its wallet's transaction.
    while let Some(rec) = w.log.get(w.next) {
        let rec = rec.clone();
        let name = s(&rec["name"]).to_string();
        let op = match s(&rec["op"]) {
            "rating scan unit" => {
                w.scan_unit();
                continue;
            }
            "RATING_SET" => w.rating_of(&rec),
            "CHAMPION_CREATE" => {
                let c = label_of(&rec["returned"]);
                create(c, c)
            }
            "BALANCE_TRANSFER" => w.transfer_of(&rec),
            other => panic!("{name}: the checks' replay has no {other}"),
        };
        if rec.get("frozenBy").and_then(Json::as_str) == Some("score") {
            let c = w.champion(&pid(identity_of(s(&rec["signer"]))));
            let freeze = format!("{:?}", (c.frozen_since_ms, c.clear_at_ms));
            same(&mut w.misses, &format!("{name}: the champion's record before it"), freeze, "(0, 0)");
        }
        w.tx(&name, op);
    }
    w.done("checks");
}

/// The body-signature rule's records (0x3152 naming a body field), each
/// run in the set its `openSet` names. Rule version 17's: K marked, then
/// K's signed listing, whose `signed` field rule version 17 shuts (0x010A
/// at step 6, before the rule), and the rule-only records, a champion's
/// signature in a body field the rule lets through. A tier 1 record, a
/// signed order no rule version opens, is the only kind not replayed.
#[test]
fn body_signatures() {
    let mut w = World::new(&file()["bodySignatures"], 17, &[]);
    // The validator has no step 9 body part: the rule set opens no signed
    // order (ORDER_FILL's `signed`, shut at step 6), which is also why a
    // tier 1 record is not replayed.
    assert!(!Open::of(&w.rules).signed, "a signed order opened, with no step 9 body part");
    let mut not_run = 0;
    while let Some(rec) = w.log.get(w.next) {
        let rec = rec.clone();
        let name = s(&rec["name"]).to_string();
        match s(&rec["openSet"]) {
            "rule version 17" => {}
            "tier 1" => {
                w.next += 1;
                not_run += 1;
                continue;
            }
            other => panic!("{name}: a set the replay doesn't run, {other}"),
        }
        if rec.get("ruleOnly").and_then(Json::as_bool) == Some(true) {
            w.rule_only(&name);
            continue;
        }
        let op = match s(&rec["op"]) {
            "CHAMPION_CREATE" => {
                let c = label_of(&rec["returned"]);
                create(c, c)
            }
            "ORDER_FILL" => order_fill(&rec["body"]),
            other => panic!("{name}: no body for {other}"),
        };
        w.tx(&name, op);
    }
    assert_eq!(w.next, w.log.len(), "bodySignatures: records the replay didn't reach");
    println!("bodySignatures: {not_run} tier 1 records not run");
    report("bodySignatures", w.log.len() - not_run, &w.misses);
}

/// A champion's wallet signs only as entry 0 (0x3152). Each record's body
/// is its own `body` where it gives one (RATING_SET's target and value, a
/// transfer's amount and recipient), else the generator's for its
/// operation, so a record the file adds runs as it stands.
#[test]
fn the_signer_rule() {
    let mut w = World::new(&file()["signers"], 17, &[]);
    while let Some(rec) = w.log.get(w.next) {
        let rec = rec.clone();
        let sp = Spec::of(&rec);
        let op = match s(&rec["op"]) {
            "CHAMPION_CREATE" => create("K", "K"),
            "BALANCE_TRANSFER" => w.transfer_of(&rec),
            "RATING_SET" => w.rating_of(&rec),
            "IDENTITY_JOIN" => Op::IdentityJoin(IdentityJoin { wallet: addr(sp.joiner.as_deref().unwrap()) }),
            "IDENTITY_MERGE" => {
                let from = pid(identity_of(&sp.merge_sources[0]));
                Op::IdentityMerge(IdentityMerge { from, keep_handle: 0, max_units: 0 })
            }
            "POLICY_SET" => policy_set(&sp.new_signers),
            other => panic!("the signer rule's records: no body for {other}"),
        };
        w.tx(s(&rec["name"]), op);
    }
    w.done("signers");
}

/// The section's changes to IDENTITY_JOIN, IDENTITY_MERGE and CONTROL_DUE.
#[test]
fn identity_checks() {
    let id = &file()["identity"];
    let mut w = World::new(&Json::Null, 17, &[]);
    assert_eq!(w.run(&Spec::alone("A", "A"), &create("K", "K"), MAX_FEE), Got::Executed(0, 0), "K marked");
    let (now17, before17) = (Params::new(w.rules.clone()), Params::new(rules_before_17()));
    let mut misses = vec![];
    let joins = id["join"].as_array().unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: FRESH });
    for (r, (into, params)) in joins.iter().zip([("K", &now17), ("K", &before17), ("Q", &now17)]) {
        held_to(&mut misses, s(&r["case"]), w.handler(params, into, &join), &r["result"]);
    }
    let merges = id["merge"].as_array().unwrap();
    let cases = [
        ("K", "Q", &now17),
        ("Q", "K", &now17),
        ("Q", "C", &now17),
        ("Q", "A", &now17),
        ("A", "Q", &now17),
        ("Q", "A", &before17),
    ];
    for (r, (into, from, params)) in merges.iter().zip(cases) {
        let op = Op::IdentityMerge(IdentityMerge { from: pid(from), keep_handle: 0, max_units: 0 });
        held_to(&mut misses, s(&r["case"]), w.handler(params, into, &op), &r["result"]);
    }
    let dues = id["controlDue"].as_array().unwrap();
    for r in dues {
        let case = s(&r["case"]);
        let rules = if n(&r["ruleVersion"]) >= u64::from(ch::RULE_VERSION) { &now17.rules } else { &before17.rules };
        let (into, kind, joiner, not_active) = match case {
            c if c.starts_with("a JOIN into K, proposed before K was marked") => ("K", CHANGE_JOIN, FRESH, false),
            c if c.starts_with("a JOIN into K when K is no longer ACTIVE") => ("K", CHANGE_JOIN, FRESH, true),
            c if c.starts_with("a JOIN into K that 1.40's table lapses") => ("K", CHANGE_JOIN, FRESH, false),
            c if c.starts_with("a REMOVE of K's wallet") => ("K", CHANGE_REMOVE, addr("K"), false),
            c if c.starts_with("a JOIN into Q, still valid") => ("Q", CHANGE_JOIN, FRESH, false),
            c if c.starts_with("a JOIN into K under rule version 15") => ("K", CHANGE_JOIN, FRESH, false),
            other => panic!("CONTROL_DUE: no case {other}"),
        };
        let mut ov = Overlay::new(&w.st);
        if not_active {
            let pk = keys::principal(&pid(into));
            let pr = Principal { status: Principal::HELD, ..typed::get::<Principal, _>(&ov, &pk).unwrap() };
            put(&mut ov, &pk, &pr).unwrap();
        }
        let change = ControlChange {
            principal_id: pid(into),
            kind,
            proposer: addr(into),
            wallet: joiner,
            due_ms: w.now,
            policy: None,
            cosigners: vec![],
            status: ControlChange::PENDING,
            reason: 0,
            lapsed_ms: 0,
            signer_key: addr(into),
            path: ControlChange::PATH_IDENTITY,
            flags: 0,
            delegate_seqs: Vec::new(),
        };
        let got = chain_exec::control::lapse_reason(&ov, &change, w.now, rules).unwrap();
        let theirs = r["reason"].as_u64();
        same(&mut misses, case, format!("{:?}", got.map(u64::from)), format!("{theirs:?}"));
    }
    report("identity", joins.len() + merges.len() + dues.len(), &misses);
}

/// An identity case's result held to the file's: a refusal exactly; a
/// pass to anything but the champions' two refusals, as the checks after
/// them are not the case's.
fn held_to(misses: &mut Vec<String>, what: &str, got: Result<(), Fail>, want: &Json) {
    let want = (u16::try_from(n(&want[0])).unwrap(), u32::try_from(n(&want[1])).unwrap());
    let champions_code = |c: u16| c == codes::CHAMPION_WALLET || c == codes::FOUNDER_MERGE;
    let ok = match (&got, want) {
        (Err(Fail::Rule(r)), (0, 0)) => !champions_code(r.code),
        (_, (0, 0)) => true,
        (Err(Fail::Rule(r)), _) => (r.code, r.detail) == want,
        _ => false,
    };
    if !ok {
        misses.push(format!("{what}: {got:?}, the file {want:?}"));
    }
}

/// Rule versions 15 and 16: the three fail step 1, and no Principal or
/// Receivable is written at schemaVersion 2.
#[test]
fn below_seventeen() {
    let b = &file()["belowSeventeen"];
    let mut w = World::new(&b["log"], 15, &[]);
    w.tx("CHAMPION_CREATE at rule version 15", create("K", "K"));
    w.tx("CHAMPION_UPDATE at rule version 15", pause());
    w.tx("STORE_ROOT_SET at rule version 15", Op::StoreRootSet(store(0, 0, 1, "n", 1)));
    w.rv = 16;
    w.tx("CHAMPION_CREATE at rule version 16", create("K", "K"));
    w.tx("CHAMPION_UPDATE at rule version 16", pause());
    w.tx("STORE_ROOT_SET at rule version 16", Op::StoreRootSet(store(0, 0, 1, "n", 1)));
    let mut versions = BTreeSet::new();
    for lb in LABELS.into_iter().chain(["M2"]) {
        if lb != "P" && lb != "M2" {
            versions.insert(w.version(&keys::principal(&pid(lb))));
        }
        let r = w.raw(&keys::receivable(&addr(lb)));
        if !r.is_empty() {
            versions.insert(records::schema_version_of(&r).unwrap_or(0));
        }
    }
    let theirs: Vec<u64> = b["principalAndReceivableVersions"].as_array().unwrap().iter().map(n).collect();
    let mine: Vec<u64> = versions.into_iter().map(u64::from).collect();
    same(&mut w.misses, "Principal and Receivable schema versions", format!("{mine:?}"), format!("{theirs:?}"));
    w.done("belowSeventeen");
}

/// 6529 AI's 31 vectors on P61's rules, then P61's own cases on the state
/// they leave.
#[test]
fn the_sequence() {
    let seq = &file()["sequence"];
    let mut w = World::new(&seq["log"], 17, &[]);
    let (k, enc) = (pid("K"), ch::STORE_ENCRYPTED);
    w.tx("CHAMPION_CREATE with consent signed by another identity's wallet", create("K", "C"));
    w.tx("CHAMPION_CREATE of an identity with two wallets", create("M", "M"));
    w.tx("CHAMPION_CREATE of an identity whose wallet has never signed", create("N", "N"));
    w.tx("CHAMPION_CREATE by founder A of identity K", create("K", "K"));
    w.tx("CHAMPION_CREATE of K again", create("K", "K"));
    w.now += 5 * MINUTE;
    w.tx("C's wallet sends 100 to the champion's wallet", w.transfer(100 * E18, "K"));
    w.tx("the champion's wallet pays 10", w.transfer(10 * E18, "P"));
    w.tx("the champion's wallet pays 5", w.transfer(5 * E18, "P"));
    w.tx("16 sent today with fees; 33.5 and a base unit more", w.transfer(33 * E18 + E18 / 2 + 1, "P"));
    w.tx("exactly 50 with maxFee", w.transfer(33 * E18, "P"));
    w.tx(
        "the cap reached: a store update's maxFee alone passes it",
        Op::StoreRootSet(store(0, 0, 1, "notes v1", 2048)),
    );
    w.now += DAY;
    w.tx("the next day: store 0, public, version 1", Op::StoreRootSet(store(0, 0, 1, "notes v1", 2048)));
    let v1 = w.now;
    w.now += 30 * MINUTE;
    w.tx("store 0, version 2, 30 minutes later", Op::StoreRootSet(store(0, 0, 2, "notes v2", 4096)));
    w.now = v1 + HOUR;
    w.tx("store 0, version 2, exactly an hour after version 1", Op::StoreRootSet(store(0, 0, 2, "notes v2", 4096)));
    w.tx("store 0 marked encrypted, after a public first root", Op::StoreRootSet(store(0, enc, 3, "notes v3", 4096)));
    w.tx("store 1, encrypted, version 1", Op::StoreRootSet(store(1, enc, 1, "private v1", 65_536)));
    w.tx("store 4: there are 4 stores, 0 to 3", Op::StoreRootSet(store(4, 0, 1, "notes v1", 1)));
    w.now += 10 * MINUTE;
    for (rater, value) in [("A", 3000), ("C", 5000), ("D", -9000)] {
        let op = w.rating(rater, "K", value);
        w.tx(&format!("RATING_SET by {rater}: "), op);
    }
    w.tx("a frozen champion's store root, principal the champion", Op::StoreRootSet(store(0, 0, 3, "notes v3", 4096)));
    w.tx("a frozen champion's wallet, principal zero", w.transfer(E18, "P"));
    w.tx("E's wallet sends 20 to the frozen champion's wallet", w.transfer(20 * E18, "K"));
    w.now += HOUR;
    let op = w.rating("D", "K", -7000);
    w.tx("RATING_SET by D: -7,000 REP, so REP is 1,000", op);
    let clear_at = w.now + ch::UNFREEZE_WAIT_MS;
    w.now = clear_at - 1;
    w.tx("a millisecond before the freeze ends", Op::StoreRootSet(store(1, enc, 2, "private v2", 65_536)));
    w.now = clear_at;
    w.tx("at the freeze's end", Op::StoreRootSet(store(1, enc, 2, "notes v4", 70_000)));
    w.now += HOUR;
    w.tx("CHAMPION_UPDATE by someone not the founder", pause());
    w.tx("the founder pauses the champion", pause());
    w.tx("a paused champion's transfer", w.transfer(E18, "P"));
    let unpause = update("K", 7, charter_of(2), 40 * E18, 0);
    w.tx("the founder unpauses it, with a new charter and a cap of 40", Op::ChampionUpdate(unpause));
    w.tx("the champion's transfer after the pause", w.transfer(E18, "P"));
    assert_eq!(w.next, usize::try_from(n(&seq["aiSteps"])).unwrap(), "6529 AI's steps");
    // P61's own cases.
    let c = w.champion(&k);
    let out = if c.out_day == ch::utc_day(w.now) { c.out_today } else { 0 };
    w.tx_fee("the cap's equality at step 9", Op::StoreRootSet(store(0, 0, 3, "notes v3", 4096)), 40 * E18 - out);
    w.tx_fee("one base unit past the cap at step 9", Op::StoreRootSet(store(0, 0, 4, "notes v4", 4096)), 1);
    w.catch_up();
    w.now += DAY;
    w.apply_day(ch::utc_day(w.now), &[]);
    w.scan_cut("C", "K", 2000);
    w.finish_rating_scan(w.day());
    w.tx("the score below zero by the rating scan alone", w.transfer(E18, "P"));
    w.now += MINUTE;
    w.pass_block("the day's champion pass runs R for N and K", 2_000_000);
    w.now += HOUR;
    let op = w.rating("A", "K", 5000);
    w.tx("RATING_SET by A: +5,000, so REP is 0", op);
    w.now += DAY;
    let op = w.rating("D", "K", -7100);
    w.tx("RATING_SET by D: -7,100 inside the wait", op);
    w.now += HOUR;
    let op = w.rating("F", "K", 100);
    w.tx("RATING_SET by F: +100, REP 0", op);
    w.catch_up();
    w.now += DAY;
    w.apply_day(ch::utc_day(w.now), &[]);
    w.scan_cut("A", "K", 4000);
    w.finish_rating_scan(w.day());
    w.now += MINUTE;
    w.pass_block("the pass sees the dip inside the wait and resets it", 2_000_000);
    w.now += DAY;
    w.apply_day(ch::utc_day(w.now), &[]);
    w.scan_cut("D", "K", -5000);
    w.finish_rating_scan(w.day());
    w.now += MINUTE;
    w.pass_block("the next day's pass: the score is back at 1,100", 2_000_000);
    let restarted = w.now + ch::UNFREEZE_WAIT_MS;
    w.now = restarted - 1;
    w.tx("a millisecond before the restarted wait ends", w.transfer(E18, "P"));
    w.now += 1;
    w.tx("at its end", w.transfer(E18, "P"));
    w.tx("principal K sends 2 from its leftover of rule version 6", w.transfer(2 * E18, "P"));
    let op = w.rating("F", "K", -2000);
    w.tx("PTDH_RATE in F's name, -2,000 on K", op);
    let op = w.rating("C", "Q", 10);
    w.tx("RATING_SET by C of Q, no champion: no branch", op);
    let fin = &seq["final"];
    let (ck, cn) = (w.champion(&k), w.champion(&pid("N")));
    w.champion_eq("the final K", &ck, &fin["championK"]);
    w.champion_eq("the final N", &cn, &fin["championN"]);
    w.stores_eq("K", &fin["storesK"]);
    for (i, want) in fin["championAt"].as_array().unwrap().iter().enumerate() {
        let at = typed::get::<ChampionAt, _>(&w.st, &keys::champion_at(u32::try_from(i).unwrap())).unwrap();
        same(&mut w.misses, &format!("ChampionAt[{i}]"), hex(&at.champion), s(want));
    }
    w.scan_eq("the final ChampionScan", &fin["championScan"]);
    w.done("sequence");
}

/// Three champions, each rated -5 by D, and a pass that lags a day.
#[test]
fn the_lagged_pass() {
    let lagged = &file()["laggedPass"];
    let mut w = World::new(&lagged["log"], 17, &[("K", 10), ("L", 10), ("Q", 10)]);
    let d0 = ch::utc_day(T0);
    for lb in ["K", "L", "Q"] {
        w.tx(&format!("CHAMPION_CREATE of {lb}"), create(lb, lb));
        let op = w.rating("D", lb, -5);
        w.tx(&format!("RATING_SET by D of {lb}: -5, score 5"), op);
    }
    let d = d0 + 1;
    let start_of = |day: u32| u64::from(day) * DAY;
    w.now = start_of(d);
    w.apply_day(d, &[("K", 10), ("L", 10), ("Q", 10)]);
    w.now = start_of(d + 1) - 30_000;
    w.finish_rating_scan(d);
    w.pass_block("day D's rating scan finishes at 23:59:30", 0);
    w.now = start_of(d + 1);
    w.apply_day(d + 1, &[("K", 10), ("L", 0), ("Q", 10)]);
    w.pass_block("D + 1 applied at 00:00, the pass under way", 0);
    w.now += 30_000;
    w.pass_block("the unit for K, D + 1's cap of 10", 0);
    w.now = start_of(d + 2);
    w.apply_day(d + 2, &[("K", 0), ("L", 10), ("Q", 10)]);
    w.now += 30_000;
    w.pass_block("D + 2 applied while D + 1's rating scan runs", 0);
    w.finish_rating_scan(d + 2);
    w.now += 30_000;
    w.pass_block("the rating scan took D + 2", 2_000_000);
    for lb in ["K", "L", "Q"] {
        let c = w.champion(&pid(lb));
        w.champion_eq(&format!("the final {lb}"), &c, &lagged["final"][lb]);
    }
    w.done("laggedPass");
}

/// K's Principal before and after CHAMPION_CREATE, A's as its founder, the
/// two Receivables, and the malformed values.
#[test]
fn encodings() {
    let e = &file()["encodings"];
    let mut w = World::new(&Json::Null, 17, &[]);
    let (pk, pa) = (keys::principal(&pid("K")), keys::principal(&pid("A")));
    let mut misses = vec![];
    let value = |what: &str| s(&e[what]["value"]).to_string();
    same(&mut misses, "principalV1", hex(&w.raw(&pk)), value("principalV1"));
    same(&mut misses, "founderV1", hex(&w.raw(&pa)), value("founderV1"));
    assert_eq!(w.run(&Spec::alone("A", "A"), &create("K", "K"), MAX_FEE), Got::Executed(0, 0), "K marked");
    same(&mut misses, "principalV2", hex(&w.raw(&pk)), value("principalV2"));
    same(&mut misses, "founderV2", hex(&w.raw(&pa)), value("founderV2"));
    same(&mut misses, "receivableV2", hex(&w.raw(&keys::receivable(&addr("K")))), value("receivableV2"));
    same(&mut misses, "receivableV1", hex(&w.raw(&keys::receivable(&addr("C")))), value("receivableV1"));
    let n_by_k = Op::ChampionCreate(create_body("N", "N", "K"));
    assert_eq!(w.run(&Spec::alone("K", "K"), &n_by_k, MAX_FEE), Got::Executed(0, 0), "K, a champion, founds N");
    same(&mut misses, "championAndFounder", hex(&w.raw(&pk)), value("championAndFounder"));
    let malformed = e["malformed"].as_array().unwrap();
    for r in malformed {
        let case = s(&r["case"]);
        let family = if case.starts_with("Principal") { 0x0101 } else { 0x0904 };
        let got = records::decode_value_in(family, &x(&r["value"])).err();
        let want = Some(RecordError::Decode(code_hex(&r["result"])));
        same(&mut misses, case, format!("{got:?}"), format!("{want:?}"));
    }
    report("encodings", 4 + malformed.len(), &misses);
}

fn class_name(c: Option<WalletOp>) -> &'static str {
    match c {
        Some(WalletOp::Policy) => "POLICY",
        Some(WalletOp::Everyday) => "EVERYDAY",
        Some(WalletOp::Stop) => "STOP",
        Some(WalletOp::Money) => "MONEY",
        Some(_) => "another class",
        None => "none",
    }
}

fn path_name(p: Path) -> &'static str {
    match p {
        Path::Everyday => "EVERYDAY",
        Path::Money => "MONEY",
        Path::Policy => "POLICY",
        Path::Stop => "STOP",
        Path::SoloStop => "the solo stop",
        _ => "another path",
    }
}

fn class_op(label: &str) -> Op {
    match label {
        "CHAMPION_CREATE" => create("K", "K"),
        "STORE_ROOT_SET" => Op::StoreRootSet(store(0, 0, 1, "notes v1", 2048)),
        "CHAMPION_UPDATE" | "CHAMPION_UPDATE, a pause alone" => pause(),
        "CHAMPION_UPDATE, an unpause" => Op::ChampionUpdate(update("K", ch::UPDATE_PAUSED, ZERO32, 0, 0)),
        "CHAMPION_UPDATE, a new cap" => Op::ChampionUpdate(update("K", ch::UPDATE_CAP, ZERO32, E18, 0)),
        other => panic!("classes: no operation {other}"),
    }
}

fn wallet_state(policy: &WalletPolicy, locked: bool, pending: Option<u8>, solo_ok: bool) -> WalletState<'_> {
    WalletState {
        policy,
        pending,
        locked,
        bucket_left: 0,
        spendable: 0,
        solo_ok,
        escrow: EscrowRead::NotRead,
        named_pending: None,
        control_waits: false,
        control_senior: false,
    }
}

/// 1.29's classes for a wallet with its own rules, the generator's default
/// policy, and 1.30's under an identity's policy.
#[test]
fn classes() {
    let c = &file()["classes"];
    let rules = Rules::champions_preview(net());
    let keys3 = [Wallet::from_seed(b"classes: P"), Wallet::from_seed(b"classes: B"), Wallet::from_seed(b"classes: H")];
    let (p, b, h) = (keys3[0].address(), keys3[1].address(), keys3[2].address());
    let pol = default_policy(&p, &b, &h);
    let mut misses = vec![];
    let rows = c["wallet"].as_array().unwrap();
    let verdict = |st: &WalletState<'_>, a: &Admitted, signers: &[[u8; 20]]| match wr::judge(st, a, signers, T0, &rules)
    {
        Ok(v) => ("admitted".to_string(), path_name(v.path)),
        Err(r) => (format!("0x{:04X}", r.code), "none"),
    };
    for r in rows {
        let label = s(&r["op"]);
        let a = admit(&rules, rules.version, pid("A"), &keys3[0], &class_op(label)).unwrap();
        let what = format!("{label}, {} {}", r["signers"], r["locked"]);
        let got_class = class_name(wr::wallet_op_in(&a.op, T0, &rules, EscrowRead::NotRead));
        same(&mut misses, &format!("{what}: class"), got_class, s(&r["class"]));
        let signers: Vec<[u8; 20]> = r["signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| match s(x) {
                "P" => p,
                "B" => b,
                other => panic!("classes: no signer {other}"),
            })
            .collect();
        let locked = r["locked"].as_bool().unwrap();
        let (result, rule) = verdict(&wallet_state(&pol, locked, None, false), &a, &signers);
        let theirs = match s(&r["result"]) {
            "admitted" => "admitted".to_string(),
            "SIGNER_THRESHOLD" => format!("0x{:04X}", codes::SIGNER_THRESHOLD),
            "WALLET_LOCKED" => format!("0x{:04X}", codes::WALLET_LOCKED),
            other => panic!("classes: no result {other}"),
        };
        if theirs == "admitted" && result == theirs {
            same(&mut misses, &format!("{what}: the rule met"), rule, s(&r["ruleMet"]));
        }
        same(&mut misses, &format!("{what}: result"), result, theirs);
    }
    // The solo stop: P alone pauses nothing, though it stops a waiting
    // RECOVERY with POLICY_CANCEL.
    let solo = pol.with_solo_stop(0);
    let ps = &c["pauseWithSoloStop"];
    let a = admit(&rules, rules.version, pid("A"), &keys3[0], &pause()).unwrap();
    let (result, _) = verdict(&wallet_state(&solo, false, Some(2), true), &a, &[p]);
    same(&mut misses, "a pause alone, the solo stop's member", result, s(&ps["code"]));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 });
    let a = admit(&rules, rules.version, ZERO32, &keys3[0], &cancel).unwrap();
    let (result, rule) = verdict(&wallet_state(&solo, false, Some(2), true), &a, &[p]);
    same(
        &mut misses,
        "POLICY_CANCEL, the solo stop's member",
        format!("{result} by {rule}"),
        "admitted by the solo stop",
    );
    same(&mut misses, "POLICY_CANCEL, the file", s(&ps["policyCancelSameSigners"]), "admitted by the solo stop");
    // An identity's policy: from rule version 17 only; at 15 the three fail
    // step 1.
    let before = rules_before_17();
    let ids = c["identity"].as_array().unwrap();
    for r in ids {
        let label = s(&r["op"]);
        let rv = u32::try_from(n(&r["ruleVersion"])).unwrap();
        let in_force = if rv >= ch::RULE_VERSION { &rules } else { &before };
        let got_class = match admit(in_force, rv, pid("A"), &wallet("A"), &class_op(label)) {
            Ok(a) => match a.policy_class_in(in_force.ptdh_classes()) {
                Some(class::POLICY) => "POLICY",
                Some(class::MONEY) => "MONEY",
                Some(_) => "another class",
                None => "none",
            },
            Err(e) if e.code == 0x0107 => "none",
            Err(e) => panic!("{label} at rule version {rv}: {e:?}"),
        };
        same(&mut misses, &format!("{label} at rule version {rv}"), got_class, s(&r["class"]));
    }
    for (label, want_class) in c["walletBelowSeventeen"].as_object().unwrap() {
        assert!(want_class.is_null(), "{label}: a class below rule version 17");
        for rv in [15, 16] {
            let in_force = if rv >= ch::RULE_VERSION { &rules } else { &before };
            let refused = admit(in_force, rv, pid("A"), &wallet("A"), &class_op(label)).map(|_| ()).map_err(|e| e.code);
            same(
                &mut misses,
                &format!("{label}'s wallet class at rule version {rv}"),
                format!("{refused:?}"),
                "Err(263)",
            );
        }
    }
    report("classes", rows.len() + ids.len() + 1, &misses);
}
