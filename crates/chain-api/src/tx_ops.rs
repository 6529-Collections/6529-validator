//! What a transaction does, as `GET /chain/tx/{id}` shows it: its
//! operation's fields (`op`) and who signed it (`signers`), read from the
//! transaction's bytes in its block with chain-tx's own decoders
//! (`SignedTx::decode`, `Op::from_value`).
//!
//! [`ENTRIES`] is the one table of operations: one row per operation code,
//! with the operation's name and the fields its body shows. The page's
//! plain-word record of a transaction reads those fields by name.
//!
//! **Adding an operation.** When a family adds an operation to chain-tx
//! (its code, its schema row and its `Op` variant), it adds here:
//!
//! 1. one row in [`ENTRIES`]: the code; the name, chain-tx's name of the
//!    code in lower case; and `fields`, which takes the typed body and
//!    returns a JSON object of plain snake_case names, `None` for another
//!    operation's body. `Tx` gives the header and the txId beside it. An
//!    operation that makes an object (an account, a grant, a group, a wave,
//!    a decision, an entry, a poll) names it, by the ID its handler derives
//!    (`ObjectId(txId, i, kind)`), since later operations refer to it. The
//!    ID is named whatever the transaction's result, as the body alone
//!    gives it; the object exists only when `result.ok` is true, so a page
//!    checks that before it links one;
//! 2. one case in this module's tests (`tests_tx_ops.rs`, `cases`): a body,
//!    and the exact JSON its row gives;
//! 3. when it makes an account, or names a wallet or an identity it acts
//!    for, a look at chain-node's `store::index::signer_keys`, which lists
//!    each transaction under the accounts an account's history
//!    (`/chain/account/{id}/txs`) finds it by. It reads what the index
//!    keeps of a row (the header's principal and key, the txId, the result);
//!    an account named only in a body is listed when the operation is one
//!    of `store::index::extra::NAMED_OPS`, whose bodies the index reads
//!    (`BlockExtra::fill_named`), and not otherwise.
//!
//! `every_operation_has_a_row` fails while an operation chain-tx can decode
//! or a rule version runs has no row, and `every_row_has_a_case` while a
//! row has no case. An operation no rule version runs is listed in
//! [`NOT_RUN`] instead. Operations in the extended registry use their
//! typed body fields directly.
//!
//! **Values**, as the chain API writes them everywhere: an ID, hash or key
//! as `0x` and 64 hex digits; an address as `0x` and 40; an account as
//! `0x` and 40 for an address, 64 for an identity; an amount, a duration,
//! and any other number of 64 bits or more but a time, as a decimal
//! string; times as Unix ms numbers, days as day numbers. A time in another
//! unit says so in its name: an NFT delegation's expiry is Unix seconds,
//! as NFTDelegation writes it, `expiry_s`, `null` for one that never
//! expires (0). A code is a word where its meaning is fixed (`"rep"`,
//! `"address"`), `null` for a value no word is defined for; a number the
//! API uses elsewhere (a key type, an object kind) stays, its word beside
//! it in `<field>_name`; a flags field stays, its set bits' words beside it
//! in `flag_names`. An empty text or CID, and an absent (zero) ID, are
//! `null`. A field is never named `type`: that is the operation's.

use chain_tx::ai_channels as ach;
use chain_tx::ai_models as am;
use chain_tx::ai_ops::{self as ao, ServingGrant};
use chain_tx::asset_ops as aso;
use chain_tx::champions as ch;
use chain_tx::content_ops as cto;
use chain_tx::curation as cu;
use chain_tx::decision_ops::config;
use chain_tx::envelope::SignedTx;
use chain_tx::escrow as eo;
use chain_tx::eth_ops as etho;
use chain_tx::hash::{keccak256, word_address, B32};
use chain_tx::header::{TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER, ROLE_SPONSOR};
use chain_tx::holds;
use chain_tx::ids::{self, kind};
use chain_tx::market_ops as mo;
use chain_tx::nft_ops as no;
use chain_tx::ops::{self, code, Op};
use chain_tx::private_groups as pg;
use chain_tx::ptdh_ops as po;
use chain_tx::shared::{class, Policy, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sponsor as so;
use chain_tx::statements;
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::{self as wr, WalletPolicy};
use chain_tx::wave_ops as wo;
use node_api::chain::{SignerRole, TxOp, TxSigner};
use node_api::hex::{h, h32};
use serde_json::{json, Map, Value};

use crate::network::account_text;

/// What a row reads beside the body.
pub struct Tx<'a> {
    pub header: &'a TxHeader,
    pub tx_id: &'a B32,
}

/// One operation's row.
pub struct Entry {
    /// Its code (chain-tx's `ops::code`).
    pub code: u16,
    /// `op.type`: chain-tx's name of the code in lower case.
    pub name: &'static str,
    /// Its body's fields, a JSON object; `None` for another operation's
    /// body.
    pub fields: fn(&Op, &Tx<'_>) -> Option<Value>,
}

/// The operations chain-tx has a schema row for but no typed body, which
/// no rule version runs: no block holds one, so no row reads one. The
/// tests check that no rule version runs them.
pub const NOT_RUN: [u16; 4] = [0x0C04, 0x0D08, 0x0E01, 0x0E02];

// ------------------------------------------------------------ values

/// A NETWORK proposal describes a request. Its fields say nothing about
/// delivery or execution on the destination chain.
pub(crate) fn outbound_fields(action: &chain_tx::network::NetworkAction) -> Option<Value> {
    use chain_tx::network::{names, Outbound, OUTBOUND};
    if action.pair != OUTBOUND {
        return None;
    }
    let a = Outbound::parse(&action.body)?;
    Some(json!({
        "type": names(OUTBOUND)?.kind, "opVersion": OUTBOUND.1,
        "destination_chain_id": a.destination_chain_id.to_string(),
        "receiver": address(&a.receiver),
        "action_type": id(&a.action_type), "payload_hash": id(&a.payload_hash),
        "valid_from_ms": a.valid_from_ms.to_string(), "valid_until_ms": a.valid_until_ms.to_string(),
    }))
}

fn id(b: &B32) -> Value {
    json!(h32(b))
}

/// An ID, or `null` when zero (absent).
fn opt_id(b: &B32) -> Value {
    if *b == [0; 32] {
        Value::Null
    } else {
        id(b)
    }
}

fn address(a: &[u8; 20]) -> Value {
    json!(h(a))
}

/// An escrow's template (`escrow::template`): a payment a controller
/// releases, or a prize a decision's result pays.
const ESCROW_TEMPLATES: [(u8, &str); 2] = [(1, "controlled"), (2, "prize")];

/// CURATION_ENTRY_SET's `act`: an add or a move, or a removal.
const CURATION_ACTS: [(u8, &str); 2] = [(cu::act::SET, "set"), (cu::act::REMOVE, "remove")];

/// An address, or `null` when zero (absent).
fn opt_address(a: &[u8; 20]) -> Value {
    if *a == [0; 20] {
        Value::Null
    } else {
        address(a)
    }
}

fn account(b: &B32) -> Value {
    json!(account_text(b))
}

/// An account, or `null` when zero (absent).
fn opt_account(b: &B32) -> Value {
    if *b == [0; 32] {
        Value::Null
    } else {
        account(b)
    }
}

/// A number of 64 bits or more, an amount among them: a decimal string.
fn big(n: impl ToString) -> Value {
    json!(n.to_string())
}

/// A text, or `null` when empty.
fn text(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        json!(s)
    }
}

/// Bytes such as a CID or a public key as `0x` and hex, or `null` when
/// empty.
fn bytes(b: &[u8]) -> Value {
    if b.is_empty() {
        Value::Null
    } else {
        json!(h(b))
    }
}

/// The word for code `v`, or `null` for a code `words` doesn't name.
fn word(v: u8, words: &[(u8, &str)]) -> Value {
    words.iter().find(|(c, _)| *c == v).map_or(Value::Null, |(_, w)| json!(w))
}

/// An account kind: a principal (an identity) or an address. The two
/// kinds are 1 and 2 wherever a body names one (a transfer's recipient, a
/// payout's, a group member, a pTDH grantee).
const ACCOUNT_KINDS: [(u8, &str); 2] = [(1, "identity"), (2, "address")];

/// An account named by its kind: an identity's ID, or an address word as
/// its address.
fn kind_and_account(k: u8, b: &B32) -> (Value, Value) {
    (word(k, &ACCOUNT_KINDS), account(b))
}

/// A 16-byte UUID as text, `8-4-4-4-12` lowercase hex; `null` when zero.
fn uuid(u: &[u8; 16]) -> Value {
    if *u == [0; 16] {
        return Value::Null;
    }
    let x: String = u.iter().map(|b| format!("{b:02x}")).collect();
    json!(format!("{}-{}-{}-{}-{}", &x[..8], &x[8..12], &x[12..16], &x[16..20], &x[20..]))
}

/// A big-endian uint256 as a decimal string.
pub(crate) fn uint256(b: &B32) -> String {
    let mut n = *b;
    let mut digits = Vec::new();
    while n.iter().any(|x| *x != 0) {
        let mut rem = 0u32;
        for x in n.iter_mut() {
            let cur = (rem << 8) | u32::from(*x);
            *x = u8::try_from(cur / 10).unwrap_or(0);
            rem = cur % 10;
        }
        digits.push(char::from(b'0' + u8::try_from(rem).unwrap_or(0)));
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.iter().rev().collect()
}

/// The wallet that signed, as the header names it: a wallet's own key with
/// no grant, whose keyId is the wallet's address word (admission's header
/// rule 4). The key types: 1; a contract wallet's 3 (rule version 18); a
/// raw P-256 key's 5 or a passkey's 6 (rule version 9); and a contract
/// wallet's delegate's 24 (rule version 19), which signs for keyId's
/// wallet. Step 8 proves the key and, with no policy on the wallet,
/// compares it with keyId; with one, step 9 holds it to the wallet's
/// members. So the wallet is keyId's, never entry 0's own key address.
/// `null` for a session key (key type 2, or 1 with a grant), which none of
/// the operations that name this wallet admits, and for any other key
/// type. `signers_of` names the signer's wallet for the same key types.
fn signing_wallet(h: &TxHeader) -> Value {
    if matches!(h.key_type, 1 | 3 | 5 | 6 | KEY_TYPE_DELEGATE) && !h.is_session_key() {
        word_address(&h.key_id).map_or(Value::Null, |a| address(&a))
    } else {
        Value::Null
    }
}

/// An operation code's name, or `0x` and its 4 hex digits.
fn op_name(c: u16) -> Value {
    entry(c).map_or_else(|| json!(format!("0x{c:04x}")), |e| json!(e.name))
}

fn policy(p: &Policy) -> Value {
    let members: Vec<Value> = p
        .members
        .iter()
        .map(|m| json!({ "kind": word(m.kind, &[(chain_tx::shared::MEMBER_WALLET, "wallet")]), "id": account(&m.id) }))
        .collect();
    json!({ "version": p.version, "members": members, "nodes": p.nodes.len() })
}

/// The classes a wallet policy's rules name (Policy version 2), by word.
const CLASS_NAMES: [(u8, &str); 5] = [
    (class::MONEY, "money"),
    (class::POLICY, "policy"),
    (class::RECOVERY, "recovery"),
    (class::EVERYDAY, "everyday"),
    (class::STOP, "stop"),
];

/// A wallet member's kind: a signer, or a helper that counts only in the
/// POLICY, RECOVERY and STOP rules.
const MEMBER_KINDS: [(u8, &str); 2] = [(MEMBER_WALLET, "wallet"), (MEMBER_HELPER, "helper")];

/// An amount of the currency (18 decimals) in whole units, to at most
/// four decimals, for words: `100`, `0.5`.
fn units(n: u128) -> String {
    const ONE: u128 = 1_000_000_000_000_000_000;
    let (whole, frac) = (n / ONE, (n % ONE) / 100_000_000_000_000);
    if frac == 0 {
        return whole.to_string();
    }
    format!("{whole}.{}", format!("{frac:04}").trim_end_matches('0'))
}

/// `n` and its noun, singular for one.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A wallet policy's members in words: "2 signers and 1 recovery helper".
fn members_words(p: &WalletPolicy) -> String {
    let helpers = p.policy.members.iter().filter(|m| m.kind == MEMBER_HELPER).count();
    let signers = p.policy.members.len() - helpers;
    let s = count(signers, "signer", "signers");
    if helpers == 0 {
        s
    } else {
        format!("{s} and {}", count(helpers, "recovery helper", "recovery helpers"))
    }
}

/// Policy version 2's fields (a wallet's, rule version 9): its members,
/// each with its kind's word; the classes its rules name; the daily limit
/// of everyday payments (a decimal string); the recovery delay in days; and
/// the member that may stop a recovery alone, `null` for none.
fn policy2(p: &WalletPolicy) -> Value {
    let members: Vec<Value> = p
        .policy
        .members
        .iter()
        .map(|m| json!({ "kind": m.kind, "kind_name": word(m.kind, &MEMBER_KINDS), "id": account(&m.id) }))
        .collect();
    let mut classes: Vec<u8> = p.policy.nodes.iter().map(|n| n.class).collect();
    classes.sort_unstable();
    classes.dedup();
    let solo = p.solo_member().map_or(Value::Null, |(a, _)| address(&a));
    json!({
        "version": p.policy.version,
        "members": members,
        "nodes": p.policy.nodes.len(),
        "classes": classes.iter().map(|c| word(*c, &CLASS_NAMES)).collect::<Vec<_>>(),
        "daily_limit": big(p.daily_limit),
        "recovery_delay_days": p.recovery_delay_days,
        "solo_stop": solo,
    })
}

/// A wallet's new rules in words: "Wallet rules set: 2 signers and 1
/// recovery helper; everyday payments up to 100 a day".
fn rules_words(p: &WalletPolicy) -> String {
    let everyday = p.policy.nodes.iter().any(|n| n.class == class::EVERYDAY);
    let limit =
        if everyday { format!("; everyday payments up to {} a day", units(p.daily_limit)) } else { String::new() };
    format!("Wallet rules set: {}{limit}", members_words(p))
}

fn transfer(t: &ops::BalanceTransfer) -> Value {
    let (kind, recipient) = kind_and_account(t.recipient_kind, &t.recipient);
    json!({
        "recipient": recipient,
        "recipient_kind": kind,
        "amount": big(t.amount),
        "asset": id(&t.asset_id),
        "memo": opt_id(&t.memo),
    })
}

const MATTERS: [(u8, &str); 2] = [(ops::MATTER_REP, "rep"), (ops::MATTER_NIC, "nic")];
const TARGETS: [(u8, &str); 2] = [(ops::TARGET_PRINCIPAL, "identity"), (ops::TARGET_WAVE, "wave")];

fn rating(o: &ops::RatingSet) -> Map<String, Value> {
    let v = json!({
        "matter": word(o.matter, &MATTERS),
        "target_kind": word(o.target_kind, &TARGETS),
        "target": id(&o.target),
        "category": opt_id(&o.category),
        "category_name": text(&o.category_name),
        "value": big(o.value),
        "prior_version": big(o.prior_version),
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// An NFT delegation's collection, delegate, use case and tokens.
fn delegation(collection: &[u8; 20], delegate: &[u8; 20], use_case: u16, all_tokens: u8, token: &B32) -> Value {
    let token_id = if all_tokens == 1 { Value::Null } else { json!(uint256(token)) };
    json!({
        "collection": address(collection),
        "all_collections": *collection == ops::ALL_COLLECTIONS,
        "delegate": address(delegate),
        "use_case": use_case,
        "all_tokens": all_tokens == 1,
        "token_id": token_id,
    })
}

/// A delegation record's scope as a word.
fn scope_word(scope: u8) -> Value {
    word(scope, &[(ops::SCOPE_IDENTITY, "identity"), (ops::SCOPE_ADDRESS, "wallet")])
}

/// A delegation record's key, as DELEGATION_REVOKE, the managers' revoke
/// and the renounce name it.
fn delegation_key(o: &ops::DelegationRevoke) -> Value {
    let head = json!({ "scope": scope_word(o.scope), "holder": account(&o.holder) });
    joined(head, delegation(&o.collection, &o.delegate, o.use_case, o.all_tokens, &o.token_id))
}

/// `a`'s fields with `b`'s added.
fn joined(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Object(mut a), Value::Object(b)) => {
            a.extend(b);
            Value::Object(a)
        }
        (a, _) => a,
    }
}

fn group_ref(g: &wo::GroupRef) -> Value {
    if g.is_none() {
        Value::Null
    } else {
        json!({ "group": id(&g.group_id), "version": g.version })
    }
}

const METRICS: [(u8, &str); 4] =
    [(wo::group::TDH, "tdh"), (wo::group::REP, "rep"), (wo::group::NIC, "nic"), (wo::group::LEVEL, "level")];

fn clauses(c: &[wo::Clause]) -> Value {
    c.iter()
        .map(|c| {
            json!({
                "metric": word(c.metric, &METRICS),
                "category": opt_id(&c.category),
                "rater": opt_account(&c.rater),
                "min": big(c.min),
                "max": big(c.max),
            })
        })
        .collect()
}

fn members(m: &[wo::Member]) -> Value {
    m.iter()
        .map(|m| {
            let (kind, member) = kind_and_account(m.kind, &m.value);
            json!({ "kind": kind, "member": member })
        })
        .collect()
}

/// A group's definition: its predicate, clauses and lists.
fn definition(mode: u8, c: &[wo::Clause], includes: &[wo::Member], excludes: &[wo::Member]) -> Value {
    json!({
        "predicate_mode": word(mode, &[(wo::group::LIST_ONLY, "list_only"), (wo::group::ALL_CLAUSES, "all_clauses")]),
        "clauses": clauses(c),
        "includes": members(includes),
        "excludes": members(excludes),
    })
}

const ROLES: [(u8, &str); 3] =
    [(wo::role::ADMIN, "admin"), (wo::role::MODERATOR, "moderator"), (wo::role::CURATOR, "curator")];
const DISPOSITIONS: [(u8, &str); 1] = [(wo::wave::ARCHIVE, "archive")];

fn decision_config(c: &wo::DecisionConfig) -> Value {
    let sources =
        [(config::CREDIT_TDH, "tdh"), (config::CREDIT_REP, "rep"), (config::CREDIT_CARD_SET_TDH, "card_set_tdh")];
    json!({
        "kind": word(c.kind, &[(wo::decision::RANK, "rank"), (wo::decision::APPROVE, "approve")]),
        "credit_source": word(c.credit_source, &sources),
        "credit_param": opt_id(&c.credit_param),
        "creditor": opt_account(&c.creditor),
        "credit_scope": word(c.credit_scope, &CREDIT_SCOPES),
        "credit_mode": word(c.credit_mode, &[(config::MODE_CURRENT, "current")]),
        "min_vote": big(c.min_vote),
        "max_vote": big(c.max_vote),
        "per_entry_cap": big(c.per_entry_cap),
        "participation_start": c.participation_start,
        "participation_end": c.participation_end,
        "voting_start": c.voting_start,
        "voting_end": c.voting_end,
        "first_result": c.first_result,
        "gaps": c.gaps.iter().map(|g| big(*g)).collect::<Vec<_>>(),
        "rolling": c.rolling,
        "schedule_end": c.schedule_end,
        "time_lock": big(c.time_lock),
        "winners_per_result": c.winners_per_result,
        "max_entries_per_author": c.max_entries_per_author,
        "outcome_template_hash": opt_id(&c.outcome_template_hash),
        "ballots": word(c.ballots, &[(config::BALLOTS_PUBLIC, "public")]),
        "threshold": big(c.threshold),
        "hold_ms": big(c.hold_ms),
        "max_winners": c.max_winners,
    })
}

fn ids_list(v: &[B32]) -> Value {
    v.iter().map(id).collect()
}

/// The object a transaction makes, its `i`-th of `kind`: `ObjectId(txId,
/// i, kind)`, as its handler derives it. Named whatever the result: the
/// object exists only when the transaction's `result.ok` is true, which a
/// page checks before it links one.
fn made(tx: &Tx<'_>, i: u32, kind: u16) -> Value {
    id(&ids::object_id(tx.tx_id, i, kind))
}

/// The words of the bits `flags` sets, each named in `bits`; a bit no word
/// is defined for is left out.
fn flag_names(flags: u16, bits: &[(u16, &str)]) -> Value {
    bits.iter().filter(|(b, _)| flags & b != 0).map(|(_, w)| json!(w)).collect()
}

/// A key type's word (P28 7.8).
const KEY_TYPES: [(u8, &str); 2] = [(1, "secp256k1"), (2, "ed25519")];

/// An object kind's word, of those a capability scope may name.
fn object_kind_name(k: u16) -> Value {
    let words = [
        (kind::PRINCIPAL, "identity"),
        (kind::ADDRESS, "address"),
        (kind::CAPABILITY, "grant"),
        (kind::GROUP, "group"),
        (kind::WAVE, "wave"),
        (kind::DECISION, "decision"),
        (kind::ENTRY, "entry"),
        (kind::RESULT, "result"),
        (kind::AWARD, "award"),
        (kind::ASSET, "asset"),
        (kind::SPONSOR_ALLOWANCE, "sponsor_allowance"),
    ];
    words.iter().find(|(c, _)| *c == k).map_or(Value::Null, |(_, w)| json!(w))
}

/// A decision's or an entry's budget: a vote's `budget_scope` and a
/// config's `credit_scope`.
const CREDIT_SCOPES: [(u8, &str); 2] = [(config::SCOPE_DECISION, "decision"), (config::SCOPE_ENTRY, "entry")];

/// A statement type's class, the one thing the chain reads of it:
/// `profile` (0x0001 to 0x7FFF, which a session key may sign) or
/// `wallet_only` (0x8000 up, a claim only a bound wallet sets).
fn statement_class(t: u16) -> &'static str {
    if statements::is_wallet_only(t) {
        "wallet_only"
    } else {
        "profile"
    }
}

/// What a provider offers and its classes of model (P61 1.17): the bits'
/// words, `offer_names` and `class_names`, beside each flags field.
const OFFERS: [(u16, &str); 5] = [
    (ao::offer::INFERENCE as u16, "inference"),
    (ao::offer::VM as u16, "vm"),
    (ao::offer::HOSTING as u16, "hosting"),
    (ao::offer::IPFS as u16, "ipfs"),
    (ao::offer::EGRESS as u16, "egress"),
];
const CLASSES: [(u16, &str); 4] = [
    (ao::class::FLOAT as u16, "float"),
    (ao::class::PROVED as u16, "proved"),
    (ao::class::TEE as u16, "tee"),
    (ao::class::UPSTREAM as u16, "upstream"),
];

/// A provider's listing, as PROVIDER_REGISTER and PROVIDER_UPDATE set it:
/// its offers and classes with their words, its document (`doc_cid` and
/// `doc_hash`, both `null` with none) and its contact addresses, each a
/// binary multiaddr as `0x` and hex.
fn listing(offers: u8, classes: u8, doc_cid: &[u8], doc_hash: &B32, contact: &[Vec<u8>]) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("offers".into(), json!(offers));
    m.insert("offer_names".into(), flag_names(offers.into(), &OFFERS));
    m.insert("classes".into(), json!(classes));
    m.insert("class_names".into(), flag_names(classes.into(), &CLASSES));
    m.insert("doc_cid".into(), bytes(doc_cid));
    m.insert("doc_hash".into(), opt_id(doc_hash));
    m.insert("contact".into(), contact.iter().map(|c| json!(h(c))).collect());
    m
}

/// A model list entry's words (6529 AI's part A, P61's model list): what
/// it reads and makes, the engines that run it and what its license asks of
/// a provider, each a bit's word beside its flags field; its kind, license
/// class and relation to its base as words.
const MODEL_KINDS: [(u8, &str); 2] = [(am::kind::MODEL, "model"), (am::kind::AGENT_IMAGE, "agent_image")];
const MODEL_INPUTS: [(u16, &str); 4] = [(1, "text"), (2, "image"), (4, "audio"), (8, "video")];
const MODEL_OUTPUTS: [(u16, &str); 10] = [
    (1, "text"),
    (2, "embedding"),
    (4, "relevance_score"),
    (8, "image"),
    (16, "speech"),
    (32, "audio"),
    (64, "video"),
    (128, "object_3d"),
    (256, "robot_actions"),
    (512, "labels"),
];
const MODEL_ENGINES: [(u16, &str); 9] = [
    (1, "llama_cpp"),
    (2, "mlx"),
    (4, "vllm"),
    (8, "sglang"),
    (16, "stable_diffusion_cpp"),
    (32, "whisper_cpp"),
    (64, "intref"),
    (128, "upstream"),
    (256, "pytorch_offline"),
];
const MODEL_CONDITIONS: [(u16, &str); 15] = [
    (1, "carry_license"),
    (1 << 1, "use_restrictions"),
    (1 << 2, "show_name"),
    (1 << 3, "service_license"),
    (1 << 4, "revenue_agreement"),
    (1 << 5, "revenue_limit"),
    (1 << 6, "funding_limit"),
    (1 << 7, "user_limit"),
    (1 << 8, "territories"),
    (1 << 9, "commercial_notice"),
    (1 << 10, "non_commercial_base"),
    (1 << 11, "no_competitors"),
    (1 << 12, "keep_guardrails"),
    (1 << 13, "prohibited_uses"),
    (1 << 14, "changeable_terms"),
];
const LICENSE_CLASSES: [(u8, &str); 4] = [
    (am::license_class::PERMISSIVE, "permissive"),
    (am::license_class::CONDITIONAL, "conditional"),
    (am::license_class::NON_COMMERCIAL, "non_commercial"),
    (am::license_class::CLOSED, "closed"),
];
const RELATIONS: [(u8, &str); 6] = [
    (am::relation::NONE, "none"),
    (am::relation::QUANTIZED, "quantized"),
    (am::relation::CONVERTED, "converted"),
    (am::relation::FINE_TUNED, "fine_tuned"),
    (am::relation::DISTILLED, "distilled"),
    (am::relation::ADAPTER, "adapter"),
];

/// MODEL_REGISTER's fields: the entry's ID, its body's fields with their
/// words, the license by its SPDX identifier (`OTHER` for one with none),
/// and how many AuditRefs it carries.
fn model_register(o: &am::ModelRegister) -> Value {
    let license = am::LICENSES.iter().find(|(l, _)| *l == o.license_id).map_or(Value::Null, |(_, n)| json!(n));
    json!({
        "model": am::model_id(o).map_or(Value::Null, |m| id(&m)),
        "kind": word(o.kind, &MODEL_KINDS),
        "inputs": o.inputs,
        "input_names": flag_names(o.inputs.into(), &MODEL_INPUTS),
        "outputs": o.outputs,
        "output_names": flag_names(o.outputs, &MODEL_OUTPUTS),
        "files_cid": bytes(&o.files_cid),
        "cid_profile": o.cid_profile,
        "files_root": opt_id(&o.files_root),
        "total_bytes": big(o.total_bytes),
        "license_id": o.license_id,
        "license": license,
        "license_class": word(o.license_class, &LICENSE_CLASSES),
        "conditions": o.conditions,
        "condition_names": flag_names(u16::try_from(o.conditions & 0x7FFF).unwrap_or(0), &MODEL_CONDITIONS),
        "engines": o.engines,
        "engine_names": flag_names(o.engines, &MODEL_ENGINES),
        "manifest_cid": bytes(&o.manifest_cid),
        "manifest_sha256": id(&o.manifest_sha256),
        "base_model": opt_id(&o.base_model_id),
        "relation": word(o.relation, &RELATIONS),
        "audit_refs": o.audit_ref.len(),
    })
}

/// A private group's class (P61 "Private groups"): members by invitation, or
/// by the wave's read rule.
const GROUP_CLASSES: [(u8, &str); 2] = [(pg::INVITE, "invite"), (pg::RULE, "rule")];

/// A private group's roster disclosure: sealed, or public (a rule group's
/// only).
const DISCLOSURES: [(u8, &str); 2] = [(pg::SEALED, "sealed"), (pg::PUBLIC, "public")];

/// Why a KEY_EPOCH_REPAIR rewinds: an invalid commit or an absent one.
const REPAIR_CAUSES: [(u8, &str); 2] = [(pg::CAUSE_INVALID, "invalid"), (pg::CAUSE_ABSENT, "absent")];

// ------------------------------------------------------------- the table

/// The rows: one for each operation a block can hold.
pub const ENTRIES: &[Entry] = &[
    // ---- identities (P61 1.14) and profiles
    Entry {
        code: code::IDENTITY_CREATE,
        name: "identity_create",
        // `identity`: the identity it makes, ObjectId(txId, 0, PRINCIPAL).
        fields: |op, tx| match op {
            Op::IdentityCreate(o) => Some(json!({
                "identity": made(tx, 0, kind::PRINCIPAL),
                "handle": text(&o.handle),
                "legacy_id": uuid(&o.legacy_id),
                "doc_cid": bytes(&o.profile_doc_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::PROFILE_REPLACE,
        name: "profile_replace",
        // `version`: the profile's version it replaces; `doc_cid` null
        // erases the profile.
        fields: |op, _| match op {
            Op::ProfileReplace(o) => Some(json!({ "version": o.expected_version, "doc_cid": bytes(&o.doc_cid) })),
            _ => None,
        },
    },
    Entry {
        code: code::HANDLE_CLAIM,
        name: "handle_claim",
        fields: |op, _| match op {
            Op::HandleClaim(o) => Some(json!({ "handle": o.handle, "previous": text(&o.expected_current) })),
            _ => None,
        },
    },
    Entry {
        code: code::ACCOUNT_CONTROL_CHANGE,
        name: "account_control_change",
        fields: |op, _| match op {
            Op::AccountControlChange(o) => {
                let policies = [(ops::FUNDS_ANY_BOUND, "any_bound"), (ops::FUNDS_ANCHOR_ONLY, "anchor_only")];
                Some(json!({
                    "anchor": address(&o.new_anchor),
                    "previous_anchor": address(&o.expected_anchor),
                    "funds_policy": word(o.new_funds_policy, &policies),
                    "previous_funds_policy": word(o.expected_funds_policy, &policies),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::POLICY_SET,
        name: "policy_set",
        // At opVersion 2 (rule version 9), a wallet's rules: Policy
        // version 2's fields and their words.
        fields: |op, _| match op {
            Op::PolicySet(p) => Some(policy(p)),
            Op::PolicySet2(p) => Some(joined(policy2(p), json!({ "words": rules_words(p) }))),
            _ => None,
        },
    },
    Entry {
        code: code::RECOVERY_START,
        name: "recovery_start",
        // At opVersion 2 (rule version 9), a wallet's recovery: the new
        // rules, and `starters`, the indexes of the members of the rules in
        // force who start it, which set its delay.
        fields: |op, _| match op {
            Op::RecoveryStart(p) => Some(policy(p)),
            Op::RecoveryStart2(r) => {
                let starters: Vec<u32> = (0..16).filter(|i| r.starters & (1 << i) != 0).collect();
                let words = format!(
                    "Recovery started by {}; the new rules have {}",
                    count(starters.len(), "signer", "signers"),
                    members_words(&r.policy)
                );
                Some(joined(policy2(&r.policy), json!({ "starters": starters, "words": words })))
            }
            _ => None,
        },
    },
    Entry {
        code: code::PROPOSAL_CREATE,
        name: "proposal_create",
        // `proposal`: the proposal it opens, chain-tx's `proposal_id`.
        fields: |op, tx| match op {
            Op::ProposalCreate(o) => Some(json!({
                "proposal": id(&ids::proposal_id(tx.tx_id)),
                "account": account(&o.account),
                "expires_at": o.expires_at,
                "action": joined(json!({ "type": op_name(o.op_type) }), transfer(&o.action)),
            })),
            // Rule version 15 (proposed): opVersion 2, an action of a listed
            // pair.
            Op::NetworkCreate(o) => Some(json!({
                "proposal": id(&ids::proposal_id(tx.tx_id)),
                "account": account(&o.account),
                "expires_at": o.expires_at,
                "action": if o.action.pair == chain_tx::network::PAIR {
                    json!({"type":"main_stage_set","opVersion":1,"decision":opt_id(&o.action.body.as_struct()?.first()?.as_b32()?)})
                } else if o.action.pair == chain_tx::network::OUTBOUND {
                    outbound_fields(&o.action)?
                } else {
                    json!({"type":chain_tx::network::names(o.action.pair)?.kind,"opVersion":o.action.pair.1})
                },
            })),
            Op::ProposalCreate2(o) => Some(json!({
                "proposal": id(&ids::proposal_id(tx.tx_id)),
                "account": account(&o.account),
                "expires_at": o.expires_at,
                "action": { "type": op_name(o.action.pair().0), "opVersion": o.action.pair().1 },
            })),
            _ => None,
        },
    },
    Entry {
        code: code::PROPOSAL_APPROVE,
        name: "proposal_approve",
        fields: |op, _| match op {
            Op::ProposalApprove2(o) => Some(json!({
                "proposal": id(&o.proposal_id), "approvals": o.entries.len(),
                "action": { "type": "network_proposal" },
            })),
            Op::ProposalApprove(o) => Some(json!({ "proposal": id(&o.proposal_id), "approvals": o.approvals.len() })),
            // Rule version 15 (proposed): a member's own approval, the
            // expiry it signs, as a proposal's row shows it, and its act.
            Op::ProposalApprove3(o) => {
                let act = [(1, "approve"), (2, "withdraw"), (3, "close")];
                Some(json!({
                    "proposal": id(&o.proposal_id),
                    "account": account(&o.account),
                    "expires_at": o.expires_at,
                    "action": { "type": op_name(o.action.pair().0), "opVersion": o.action.pair().1 },
                    "act": word(o.act, &act),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::SHARED_CREATE,
        name: "shared_create",
        // `account`: the shared account it makes, ObjectId(txId, 0,
        // PRINCIPAL), with the policy it starts under.
        fields: |op, tx| match op {
            Op::SharedCreate(p) => Some(joined(json!({ "account": made(tx, 0, kind::PRINCIPAL) }), policy(p))),
            _ => None,
        },
    },
    Entry {
        code: code::POLICY_CANCEL,
        name: "policy_cancel",
        // A wallet's (principal zero, rule version 9) has its words.
        fields: |op, tx| match op {
            Op::PolicyCancel(o) => {
                let kinds = [
                    (ops::CANCEL_WEAKENING, "weakening"),
                    (ops::CANCEL_RECOVERY, "recovery"),
                    (ops::CANCEL_PROPOSAL, "proposal"),
                ];
                let mut v = json!({ "kind": word(o.kind, &kinds), "proposal": opt_id(&o.proposal_id) });
                let words = match o.kind {
                    ops::CANCEL_WEAKENING => Some("Waiting change stopped"),
                    ops::CANCEL_RECOVERY => Some("Recovery stopped"),
                    _ => None,
                };
                if let (true, Some(w)) = (tx.header.principal == [0; 32], words) {
                    v["words"] = json!(w);
                }
                Some(v)
            }
            _ => None,
        },
    },
    Entry {
        code: code::PROPOSAL_EXECUTE,
        name: "proposal_execute",
        fields: |op, _| match op {
            Op::ProposalExecute2(proposal) => Some(json!({
                "proposal": id(proposal), "action": { "type": "network_proposal" },
            })),
            Op::ProposalExecute(o) => Some(json!({ "proposal": id(&o.proposal_id), "rep_reads": o.rep_reads.len() })),
            // Rule version 15 (proposed): opVersion 3 names its pair.
            Op::ProposalExecute3(o) => Some(json!({
                "proposal": id(&o.proposal_id),
                "action": { "type": op_name(o.op_type), "opVersion": o.op_version },
            })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_KEEP,
        name: "identity_keep",
        // An empty body: the wallet is the signer the header names.
        fields: |op, tx| match op {
            Op::IdentityKeep => Some(json!({ "wallet": signing_wallet(tx.header) })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_LEAVE,
        name: "identity_leave",
        // An empty body: the wallet that leaves is the signer the header
        // names.
        fields: |op, tx| match op {
            Op::IdentityLeave => Some(json!({ "wallet": signing_wallet(tx.header) })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_JOIN,
        name: "identity_join",
        // The wallet that joins the identity, which signs too (`joiner`).
        fields: |op, _| match op {
            Op::IdentityJoin(o) => Some(json!({ "wallet": address(&o.wallet) })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_REMOVE,
        name: "identity_remove",
        // The wallet the identity removes.
        fields: |op, _| match op {
            Op::IdentityRemove(o) => Some(json!({ "wallet": address(&o.wallet) })),
            _ => None,
        },
    },
    // ---- identity merges (P61, rule version 10)
    Entry {
        code: code::IDENTITY_MERGE,
        name: "identity_merge",
        // `merge`: the merge it starts, ObjectId(txId, 0, MERGE), its
        // reserve's holder. `into` stays (the header's principal); `from`
        // ends. `handles`: `kept`, each keeps its own, or `swapped`, `into`
        // takes `from`'s and `from` takes `into`'s.
        fields: |op, tx| match op {
            Op::IdentityMerge(o) => Some(json!({
                "merge": made(tx, 0, kind::MERGE),
                "into": account(&tx.header.principal),
                "from": account(&o.from),
                "handles": word(o.keep_handle, &[(0, "kept"), (1, "swapped")]),
                "max_units": o.max_units,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_MERGE_STEP,
        name: "identity_merge_step",
        // `into`: the identity the merge goes into, whose merge runs more.
        fields: |op, _| match op {
            Op::IdentityMergeStep(o) => Some(json!({ "into": account(&o.into), "max_units": o.max_units })),
            _ => None,
        },
    },
    // ---- profile statements (D192, rule version 10)
    Entry {
        code: code::PROFILE_STATEMENT_SET,
        name: "profile_statement_set",
        // `statement`: the slot's statement, DerivedId(principal, slot,
        // STATEMENT), which a SET of an empty slot makes; `version` the
        // slot's version it replaces, 0 when empty. `statement_type` is the
        // client's number, beside it the class the chain reads: `profile`
        // (0x0001 to 0x7FFF) or `wallet_only` (0x8000 up). `set_by`, from the
        // header: `wallet` or `device` (a session key), as the record keeps it.
        fields: |op, tx| match op {
            Op::ProfileStatementSet(o) => Some(json!({
                "statement": id(&statements::statement_id(&tx.header.principal, o.slot)),
                "slot": o.slot,
                "version": o.expected_version,
                "statement_type": o.statement_type,
                "statement_class": statement_class(o.statement_type),
                "content_hash": id(&o.content_hash),
                "set_by": if tx.header.is_session_key() { "device" } else { "wallet" },
            })),
            _ => None,
        },
    },
    Entry {
        code: code::PROFILE_STATEMENT_REMOVE,
        name: "profile_statement_remove",
        // `version`: the stored version it removes.
        fields: |op, tx| match op {
            Op::ProfileStatementRemove(o) => Some(json!({
                "statement": id(&statements::statement_id(&tx.header.principal, o.slot)),
                "slot": o.slot,
                "version": o.expected_version,
            })),
            _ => None,
        },
    },
    // ---- delegations (P61 1.14)
    Entry {
        code: code::DELEGATION_SET,
        name: "delegation_set",
        // The record is the identity's (principal p) or the signing
        // wallet's (principal zero): `scope` and `holder` say whose.
        fields: |op, tx| match op {
            Op::DelegationSet(o) => {
                let p = tx.header.principal;
                let (scope, holder) =
                    if p == [0; 32] { ("wallet", signing_wallet(tx.header)) } else { ("identity", account(&p)) };
                let head = json!({ "scope": scope, "holder": holder });
                let rest = delegation(&o.collection, &o.delegate, o.use_case, o.all_tokens, &o.token_id);
                let expiry = if o.expiry == 0 { Value::Null } else { big(o.expiry) };
                Some(joined(joined(head, rest), json!({ "expiry_s": expiry })))
            }
            _ => None,
        },
    },
    Entry {
        code: code::DELEGATION_REVOKE,
        name: "delegation_revoke",
        fields: |op, _| match op {
            Op::DelegationRevoke(o) => Some(delegation_key(o)),
            _ => None,
        },
    },
    // ---- the identity extras (P61's "Identity extras: rule version 10")
    Entry {
        code: code::HANDLE_RELEASE,
        name: "handle_release",
        // The handle the identity gives up.
        fields: |op, _| match op {
            Op::HandleRelease(o) => Some(json!({ "handle": o.expected_current })),
            _ => None,
        },
    },
    Entry {
        code: code::IDENTITY_EXIT,
        name: "identity_exit",
        // The identity the signing wallet leaves; the wallet is the signer.
        fields: |op, _| match op {
            Op::IdentityExit(o) => Some(json!({ "identity": account(&o.from) })),
            _ => None,
        },
    },
    Entry {
        code: code::DELEGATION_MANAGER_SET,
        name: "delegation_manager_set",
        // A record the signing wallet, a manager, sets for `holder`.
        fields: |op, _| match op {
            Op::DelegationManagerSet(o) => {
                let head = json!({ "scope": scope_word(o.scope), "holder": account(&o.holder) });
                let rest = delegation(&o.collection, &o.delegate, o.use_case, o.all_tokens, &o.token_id);
                let expiry = if o.expiry == 0 { Value::Null } else { big(o.expiry) };
                Some(joined(joined(head, rest), json!({ "expiry_s": expiry })))
            }
            _ => None,
        },
    },
    Entry {
        code: code::DELEGATION_MANAGER_REVOKE,
        name: "delegation_manager_revoke",
        // A record of `holder`'s the signing wallet, a manager, deletes.
        fields: |op, _| match op {
            Op::DelegationManagerRevoke(o) => Some(delegation_key(o)),
            _ => None,
        },
    },
    Entry {
        code: code::DELEGATION_RENOUNCE,
        name: "delegation_renounce",
        // A record naming the signing wallet as its delegate, which it
        // deletes.
        fields: |op, _| match op {
            Op::DelegationRenounce(o) => Some(delegation_key(o)),
            _ => None,
        },
    },
    // ---- keys and grants
    Entry {
        code: code::NONCE_SKIP,
        name: "nonce_skip",
        fields: |op, _| match op {
            Op::NonceSkip(o) => Some(json!({ "key_id": id(&o.key_id), "lane": o.lane, "next": big(o.new_next) })),
            _ => None,
        },
    },
    Entry {
        code: code::CAPABILITY_GRANT,
        name: "capability_grant",
        // `grant`: the grant it makes, ObjectId(txId, 0, CAPABILITY).
        fields: |op, tx| match op {
            Op::CapabilityGrant(o) => {
                let kinds = [(ops::GRANTEE_KEY, "key"), (ops::GRANTEE_PRINCIPAL, "identity")];
                let modes = [(ops::ACCEPT_NONE, "none"), (ops::ACCEPT_REQUIRED, "required")];
                let budgets = [
                    (ops::budget::REP, "rep"),
                    (ops::budget::NIC, "nic"),
                    (ops::budget::ASSET, "asset"),
                    (ops::budget::FEE, "fee"),
                    (ops::budget::FEE_CYCLE, "fee_cycle"),
                ];
                let scopes: Vec<Value> = o
                    .scopes
                    .iter()
                    .map(|s| {
                        json!({ "object_kind": s.object_kind, "object_kind_name": object_kind_name(s.object_kind),
                                "object": id(&s.object_id) })
                    })
                    .collect();
                let limits: Vec<Value> = o
                    .budgets
                    .iter()
                    .map(|b| {
                        json!({ "kind": word(b.kind, &budgets), "asset": opt_id(&b.asset_id), "limit": big(b.limit) })
                    })
                    .collect();
                Some(json!({
                    "grant": made(tx, 0, kind::CAPABILITY),
                    "grantee_kind": word(o.grantee_kind, &kinds),
                    "grantee": id(&o.grantee),
                    "grantee_key_type": o.grantee_key_type,
                    "grantee_key_type_name": word(o.grantee_key_type, &KEY_TYPES),
                    "grantee_public_key": bytes(&o.grantee_public_key),
                    "ops": o.ops.iter().map(|c| op_name(*c)).collect::<Vec<_>>(),
                    "flags": o.flags,
                    "flag_names": flag_names(o.flags, &[(ops::FLAG_PROXY_USE, "proxy_use")]),
                    "scopes": scopes,
                    "budgets": limits,
                    "not_before": o.not_before,
                    "expires_at": o.expires_at,
                    "accept_mode": word(o.accept_mode, &modes),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::CAPABILITY_ACCEPT,
        name: "capability_accept",
        fields: |op, _| match op {
            Op::CapabilityAccept(o) => {
                Some(json!({ "grant": id(&o.grant_id), "version": o.expected_version, "accept": o.accept }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::CAPABILITY_REVOKE,
        name: "capability_revoke",
        fields: |op, _| match op {
            Op::CapabilityRevoke(o) => {
                let cutoff = if o.p2p_seq_cutoff == 0 { Value::Null } else { big(o.p2p_seq_cutoff) };
                Some(json!({ "grant": id(&o.grant_id), "version": o.expected_version, "p2p_seq_cutoff": cutoff }))
            }
            _ => None,
        },
    },
    // A contract wallet's delegate (rule version 19).
    Entry {
        code: wd::WALLET_DELEGATE_SET,
        name: "wallet_delegate_set",
        // The signing wallet, a contract wallet, names the key that signs
        // for it; `null`, the zero address, ends its delegate's term.
        fields: |op, _| match op {
            Op::WalletDelegateSet(o) => Some(json!({ "delegate": opt_address(&o.delegate) })),
            _ => None,
        },
    },
    // ---- messaging devices (P61 "Messaging devices and records")
    Entry {
        code: code::MLS_DEVICE_SET,
        name: "mls_device_set",
        // The device of p's session key `key_id`: its MLS signature key and
        // suites, which only a wallet sets, its last-resort KeyPackage and
        // inbox locator, which the key keeps up. `version` 0 adds the
        // device; a later one renews it.
        fields: |op, _| match op {
            Op::MlsDeviceSet(o) => Some(json!({
                "key_id": id(&o.key_id),
                "mls_sig_key": id(&o.mls_sig_key),
                "suites": o.suites,
                "last_resort_kp": bytes(&o.last_resort_kp),
                "inbox": bytes(&o.inbox),
                "expires_at": o.expires_at,
                "version": o.expected_version,
            })),
            _ => None,
        },
    },
    Entry {
        code: wd::WALLET_DELEGATE_RENOUNCE,
        name: "wallet_delegate_renounce",
        // The signing wallet, `wallet`'s delegate, ends its own term.
        fields: |op, _| match op {
            Op::WalletDelegateRenounce(o) => Some(json!({ "wallet": address(&o.wallet) })),
            _ => None,
        },
    },
    Entry {
        code: code::MLS_DEVICE_REMOVE,
        name: "mls_device_remove",
        fields: |op, _| match op {
            Op::MlsDeviceRemove(o) => Some(json!({ "key_id": id(&o.key_id), "version": o.expected_version })),
            _ => None,
        },
    },
    // ---- private groups (P61 "Private groups")
    Entry {
        code: code::PRIVATE_GROUP_CREATE,
        name: "private_group_create",
        // `group`: the group it makes, ObjectId(txId, 0, PRIVATE_GROUP), for
        // the wave `wave`, its payer the signer and its payer wallet the
        // signing wallet. The keys and the relay are 32-byte values; the
        // MLS bytes travel off chain. `day_cap` is in the currency in force.
        fields: |op, tx| match op {
            Op::PrivateGroupCreate(o) => Some(json!({
                "group": made(tx, 0, kind::PRIVATE_GROUP),
                "wave": id(&o.wave_id),
                "class": word(o.class, &GROUP_CLASSES),
                "disclosure": word(o.disclosure, &DISCLOSURES),
                "commit_key": id(&o.commit_key),
                "inbox_key": id(&o.inbox_key),
                "relay": id(&o.relay),
                "day_cap": big(o.day_cap),
                "pay_until": o.pay_until_ms,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::KEY_EPOCH_COMMIT,
        name: "key_epoch_commit",
        // Epoch `epoch` + 1 of `group`: signed by the group's epoch key (key
        // type 4, `form` "epoch_key"), whose payer pays, or by a joining
        // wallet (`form` "joiner"). `ref_slot` is the slot its MLS commit
        // was made against.
        fields: |op, tx| match op {
            Op::KeyEpochCommit(o) => {
                let form = if tx.header.key_type == pg::KEY_TYPE_EPOCH { "epoch_key" } else { "joiner" };
                Some(json!({
                    "group": id(&o.g),
                    "epoch": o.n,
                    "form": form,
                    "ref_slot": big(o.ref_slot),
                    "entry_hash": id(&o.entry_hash),
                    "epoch_commitment": id(&o.epoch_commitment),
                    "next_key": id(&o.next_key),
                    "next_inbox": id(&o.next_inbox),
                    "next_relay": id(&o.next_relay),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::KEY_EPOCH_PROPOSAL,
        name: "key_epoch_proposal",
        // Proposal `index` of epoch `epoch`, signed by the group's epoch key.
        fields: |op, _| match op {
            Op::KeyEpochProposal(o) => Some(json!({
                "group": id(&o.g),
                "epoch": o.n,
                "index": o.index,
                "entry_hash": id(&o.entry_hash),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::KEY_EPOCH_REPAIR,
        name: "key_epoch_repair",
        // Rewinds `group` to epoch `to_epoch` (the body's `m`) under the new
        // key `new_key`; `cause` says why and changes no check.
        fields: |op, _| match op {
            Op::KeyEpochRepair(o) => Some(json!({
                "group": id(&o.g),
                "to_epoch": o.m,
                "new_key": id(&o.new_key),
                "cause": word(o.cause, &REPAIR_CAUSES),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::PRIVATE_GROUP_RESTART,
        name: "private_group_restart",
        // Retires `group` at epoch `epoch` and policy version
        // `policy_version` (the body's expected ones) and makes its
        // successor, ObjectId(txId, 0, PRIVATE_GROUP), with these fields,
        // its payer the signer.
        fields: |op, tx| match op {
            Op::PrivateGroupRestart(o) => Some(json!({
                "group": id(&o.g),
                "successor": made(tx, 0, kind::PRIVATE_GROUP),
                "epoch": o.expected_epoch,
                "policy_version": o.expected_policy_version,
                "class": word(o.class, &GROUP_CLASSES),
                "disclosure": word(o.disclosure, &DISCLOSURES),
                "commit_key": id(&o.commit_key),
                "inbox_key": id(&o.inbox_key),
                "relay": id(&o.relay),
                "day_cap": big(o.day_cap),
                "pay_until": o.pay_until_ms,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::PRIVATE_GROUP_PAYER_SET,
        name: "private_group_payer_set",
        // The payer's own cap and end date, or a manager taking the group
        // over as its payer; a cap of 0 is the payer's stop.
        fields: |op, _| match op {
            Op::PrivateGroupPayerSet(o) => Some(json!({
                "group": id(&o.g),
                "day_cap": big(o.day_cap),
                "pay_until": o.pay_until_ms,
            })),
            _ => None,
        },
    },
    // ---- groups and roles (P61 1.15)
    Entry {
        code: code::GROUP_CREATE,
        name: "group_create",
        // `group`: the group it makes, ObjectId(txId, 0, GROUP).
        fields: |op, tx| match op {
            Op::GroupCreate(o) => {
                let head = json!({
                    "group": made(tx, 0, kind::GROUP),
                    "controller": opt_account(&o.controller),
                    "visibility": word(o.visibility, &[(wo::group::PUBLIC, "public")]),
                    "def_hash": opt_id(&o.def_hash),
                });
                Some(joined(head, definition(o.predicate_mode, &o.clauses, &o.includes, &o.excludes)))
            }
            _ => None,
        },
    },
    Entry {
        code: code::GROUP_REPLACE,
        name: "group_replace",
        fields: |op, _| match op {
            Op::GroupReplace(o) => {
                let head = json!({
                    "group": id(&o.group_id),
                    "version": o.expected_version,
                    "controller": opt_account(&o.new_controller),
                    "def_hash": opt_id(&o.def_hash),
                });
                Some(joined(head, definition(o.predicate_mode, &o.clauses, &o.includes, &o.excludes)))
            }
            _ => None,
        },
    },
    Entry {
        code: code::ROLE_GRANT,
        name: "role_grant",
        fields: |op, _| match op {
            Op::RoleGrant(o) => Some(json!({
                "scope": id(&o.scope_id),
                "role": word(o.role, &ROLES),
                "member": account(&o.member),
                "expires_at": o.expires_at,
                "version": o.expected_version,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::ROLE_REVOKE,
        name: "role_revoke",
        fields: |op, _| match op {
            Op::RoleRevoke(o) => Some(json!({
                "scope": id(&o.scope_id),
                "role": word(o.role, &ROLES),
                "member": account(&o.member),
                "version": o.expected_version,
            })),
            _ => None,
        },
    },
    // ---- waves (P61 1.15)
    Entry {
        code: code::WAVE_CREATE,
        name: "wave_create",
        // `wave`: the wave it makes, ObjectId(txId, 0, WAVE).
        fields: |op, tx| match op {
            Op::WaveCreate(o) => Some(json!({
                "wave": made(tx, 0, kind::WAVE),
                "wave_type": word(o.wave_type, &[(wo::wave::CHAT, "chat")]),
                "controller": opt_account(&o.controller),
                "read_group": group_ref(&o.read_group),
                "post_group": group_ref(&o.post_group),
                "admin_group": group_ref(&o.admin_group),
                "metadata_cid": bytes(&o.metadata_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::WAVE_POLICY_REPLACE,
        name: "wave_policy_replace",
        // The wave's own policy with `decision` null, else a decision's.
        fields: |op, _| match op {
            Op::WavePolicyReplace(o) => Some(json!({
                "wave": id(&o.wave_id),
                "version": o.expected_version,
                "decision": opt_id(&o.decision_id),
                "config_version": o.expected_config_version,
                "controller": opt_account(&o.new_controller),
                "read_group": group_ref(&o.read_group),
                "post_group": group_ref(&o.post_group),
                "admin_group": group_ref(&o.admin_group),
                "submit_group": group_ref(&o.submit_group),
                "vote_group": group_ref(&o.vote_group),
                "metadata_cid": bytes(&o.metadata_cid),
                "config": o.decision.as_deref().map_or(Value::Null, decision_config),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::WAVE_CLOSE,
        name: "wave_close",
        fields: |op, _| match op {
            Op::WaveClose(o) => Some(json!({
                "wave": id(&o.wave_id),
                "version": o.expected_version,
                "disposition": word(o.disposition, &DISPOSITIONS),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::MODERATION_DECIDE,
        name: "moderation_decide",
        fields: |op, _| match op {
            Op::ModerationDecide(o) => {
                let subjects: Vec<Value> =
                    o.subjects.iter().map(|s| json!({ "subject": id(&s.subject_id), "version": s.version })).collect();
                Some(json!({
                    "wave": id(&o.wave_id),
                    "policy_version": o.policy_version,
                    "action": word(o.action, &[(wo::wave::DISQUALIFY, "disqualify")]),
                    "subjects": subjects,
                    "reason_hash": opt_id(&o.reason_hash),
                    "until": o.until,
                }))
            }
            _ => None,
        },
    },
    // ---- decisions, entries, votes and polls (P61 1.16)
    Entry {
        code: code::WAVE_PAUSE_SET,
        name: "wave_pause_set",
        fields: |op, _| match op {
            Op::WavePauseSet(o) => Some(json!({
                "decision": id(&o.decision_id),
                "config_version": o.expected_config_version,
                "pause_id": o.pause_id,
                "pause_version": o.expected_pause_version,
                "start": o.start,
                "end": o.end,
                "reason": o.reason,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::WAVE_PAUSE_REMOVE,
        name: "wave_pause_remove",
        fields: |op, _| match op {
            Op::WavePauseRemove(o) => Some(json!({
                "decision": id(&o.decision_id),
                "pause_id": o.pause_id,
                "pause_version": o.expected_pause_version,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::DECISION_OPEN,
        name: "decision_open",
        fields: |op, _| match op {
            Op::DecisionOpen(o) => Some(json!({
                "decision": id(&o.decision_id),
                "config_version": o.expected_config_version,
                "work_credit_au": big(o.work_credit_au),
                "work_fund_tokens": big(o.work_fund_tokens),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::SUBMISSION_CREATE,
        name: "submission_create",
        // `entry`: the entry it makes, ObjectId(txId, 0, ENTRY).
        fields: |op, tx| match op {
            Op::SubmissionCreate(o) => Some(json!({
                "entry": made(tx, 0, kind::ENTRY),
                "decision": id(&o.decision_id),
                "config_version": o.expected_config_version,
                "manifest_hash": id(&o.manifest_hash),
                "content_cid": bytes(&o.content_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::SUBMISSION_WITHDRAW,
        name: "submission_withdraw",
        fields: |op, _| match op {
            Op::SubmissionWithdraw(o) => Some(json!({ "entry": id(&o.entry_id), "version": o.expected_version })),
            _ => None,
        },
    },
    Entry {
        code: code::VOTE_SET,
        name: "vote_set",
        fields: |op, _| match op {
            Op::VoteSet(o) => Some(json!({
                "decision": id(&o.decision_id),
                "config_version": o.expected_config_version,
                "entry": id(&o.entry_id),
                "amount": big(o.amount),
                "prior_version": big(o.prior_vote_version),
                "budget_scope": word(o.budget_scope, &CREDIT_SCOPES),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POLL_CREATE,
        name: "poll_create",
        // `poll`: the poll it makes, ObjectId(txId, 0, POLL).
        fields: |op, tx| match op {
            Op::PollCreate(o) => Some(json!({
                "poll": made(tx, 0, kind::POLL),
                "wave": id(&o.wave_id),
                "options_hash": id(&o.options_hash),
                "option_count": o.option_count,
                "max_choices": o.max_choices,
                "close_time": o.close_time,
                "min_tdh": big(o.min_tdh),
                "only_posters": o.only_posters,
                "snapshot_day": o.snapshot_day,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POLL_BALLOT_SET,
        name: "poll_ballot_set",
        fields: |op, _| match op {
            Op::PollBallotSet(o) => Some(json!({
                "poll": id(&o.poll_id),
                "selection": o.selection,
                "prior_version": o.prior_version,
                "wallet": address(&o.wallet),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::SETTLEMENT_REQUEST,
        name: "settlement_request",
        fields: |op, _| match op {
            Op::SettlementRequest(o) => Some(json!({
                "decision": id(&o.decision_id),
                "occurrence": o.occurrence,
                "max_entries": o.max_entries,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::VOTE_RELEASE,
        name: "vote_release",
        fields: |op, _| match op {
            Op::VoteRelease(o) => Some(json!({ "decision": id(&o.decision_id), "voter": account(&o.voter) })),
            _ => None,
        },
    },
    Entry {
        code: code::DECISION_CREATE,
        name: "decision_create",
        // `decision`: the decision it makes, ObjectId(txId, 0, DECISION).
        fields: |op, tx| match op {
            Op::DecisionCreate(o) => Some(json!({
                "decision": made(tx, 0, kind::DECISION),
                "wave": id(&o.wave_id),
                "version": o.expected_version,
                "submit_group": group_ref(&o.submit_group),
                "vote_group": group_ref(&o.vote_group),
                "metadata_cid": bytes(&o.metadata_cid),
                "config": decision_config(&o.decision),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::DECISION_ARCHIVE,
        name: "decision_archive",
        fields: |op, _| match op {
            Op::DecisionArchive(o) => Some(json!({
                "decision": id(&o.decision_id),
                "config_version": o.expected_config_version,
                "disposition": word(o.disposition, &DISPOSITIONS),
            })),
            _ => None,
        },
    },
    // Rule version 17's submission edits: the new entry the edit makes, in
    // the place of the entry it replaces.
    Entry {
        code: code::SUBMISSION_EDIT,
        name: "submission_edit",
        fields: |op, tx| match op {
            Op::SubmissionEdit(o) => Some(json!({
                "entry": made(tx, 0, kind::ENTRY),
                "replaces": id(&o.entry_id),
                "version": o.expected_version,
                "manifest_hash": id(&o.manifest_hash),
                "content_cid": bytes(&o.content_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::DECISION_EXPORT_SET,
        name: "decision_export_set",
        // The decision export (P61 1.28, rule version 18): where a
        // decision's results go on Ethereum. `export_version` is the head
        // the sender saw (the current version, 0 with none); the set writes
        // the next one, which binds from the round after the one open now
        // (from the first round of a DRAFT). `export_line` is the contract,
        // `null` for a stop (a zero line); the notice and the window are
        // seconds.
        fields: |op, _| match op {
            Op::DecisionExportSet(o) => Some(json!({
                "wave": id(&o.wave_id),
                "decision": id(&o.decision_id),
                "export_version": o.expected_export_version,
                "export_line": if o.export_line == [0; 20] { Value::Null } else { address(&o.export_line) },
                "notice_s": o.export_notice_sec,
                "window_s": o.export_window_sec,
            })),
            _ => None,
        },
    },
    // ---- curation (P61 "Curation"): a wave's curations and their entries
    Entry {
        code: code::CURATION_CREATE,
        name: "curation_create",
        // `curation`: the curation it makes, ObjectId(txId, 0, CURATION).
        // `wave_version`: the wave's version it was sent against.
        fields: |op, tx| match op {
            Op::CurationCreate(o) => Some(json!({
                "curation": made(tx, 0, kind::CURATION),
                "wave": id(&o.wave_id),
                "wave_version": o.expected_version,
                "curators": group_ref(&o.curators),
                "metadata_cid": bytes(&o.metadata_cid),
                "order_key": h(&o.order_key),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CURATION_REPLACE,
        name: "curation_replace",
        fields: |op, _| match op {
            Op::CurationReplace(o) => Some(json!({
                "curation": id(&o.curation_id),
                "version": o.expected_version,
                "curators": group_ref(&o.curators),
                "metadata_cid": bytes(&o.metadata_cid),
                "order_key": h(&o.order_key),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CURATION_CLOSE,
        name: "curation_close",
        fields: |op, _| match op {
            Op::CurationClose(o) => Some(json!({
                "curation": id(&o.curation_id),
                "version": o.expected_version,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CURATION_ENTRY_SET,
        name: "curation_entry_set",
        // `entry`: the wave's entry it adds, moves or removes. `version`:
        // the version of the entry's place in the curation, 0 for an add;
        // `order_key` its new place, zero for a removal.
        fields: |op, _| match op {
            Op::CurationEntrySet(o) => Some(json!({
                "curation": id(&o.curation_id),
                "curation_version": o.expected_curation_version,
                "entry": id(&o.item_id),
                "act": word(o.act, &CURATION_ACTS),
                "version": o.expected_version,
                "order_key": h(&o.order_key),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CURATION_POST_SET,
        name: "curation_post_set",
        fields: |op, _| match op {
            Op::CurationPostSet(o) => Some(json!({
                "curation": id(&o.curation_id),
                "curation_version": o.expected_curation_version,
                "post": id(&o.post_id),
                "act": word(o.act, &CURATION_ACTS),
                "version": o.expected_version,
                "order_key": h(&o.order_key),
            })),
            _ => None,
        },
    },
    // ---- REP and NIC
    Entry {
        code: code::RATING_SET,
        name: "rating_set",
        // `value`: the new rating, absolute, as a decimal string.
        fields: |op, _| match op {
            Op::RatingSet(o) => Some(Value::Object(rating(o))),
            _ => None,
        },
    },
    // ---- proxy TDH (P65)
    Entry {
        code: code::PTDH_GRANT,
        name: "ptdh_grant",
        // One grant per grantee, each named: `amounts` holds one amount for
        // all, or one each. `end_day` as the body has it: from the pTDH row
        // the chain takes only a day within 366 days (owner rule R2,
        // `chain_tx::ptdh::MAX_END_DAYS`), never 0 (no end).
        fields: |op, tx| match op {
            Op::PtdhGrant(o) => {
                let s = &o.scope;
                // Grantee i's grant is ObjectId(txId, i, PTDH_GRANT).
                let grantees: Vec<Value> = (0u32..)
                    .zip(&o.grantees)
                    .map(|(i, g)| {
                        let (kind, grantee) = kind_and_account(g.kind, &g.id);
                        json!({ "kind": kind, "grantee": grantee, "grant": made(tx, i, ids::kind::PTDH_GRANT) })
                    })
                    .collect();
                let bits = [
                    (u16::from(po::scope::UNLIMITED), "unlimited"),
                    (u16::from(po::scope::NIC), "nic"),
                    (u16::from(po::scope::REP), "rep"),
                    (u16::from(po::scope::DECISIONS), "decisions"),
                    (u16::from(po::scope::WAVE_REP), "wave_rep"),
                ];
                Some(json!({
                    "scope": {
                        "flags": s.flags,
                        "flag_names": flag_names(u16::from(s.flags), &bits),
                        "categories": ids_list(&s.categories),
                        "rep_waves": ids_list(&s.rep_waves),
                        "waves": ids_list(&s.waves),
                        "decisions": ids_list(&s.decisions),
                    },
                    "end_day": o.end_day,
                    "grantees": grantees,
                    "amounts": o.amounts.iter().map(|a| big(*a)).collect::<Vec<_>>(),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::PTDH_REVOKE,
        name: "ptdh_revoke",
        fields: |op, _| match op {
            Op::PtdhRevoke(o) => Some(json!({ "grants": ids_list(&o.grant_ids) })),
            _ => None,
        },
    },
    Entry {
        code: code::PTDH_END_SET,
        name: "ptdh_end_set",
        // `end_day` as the body has it: 0 (no end) is refused, as a new
        // grant's is (owner rule R2).
        fields: |op, _| match op {
            Op::PtdhEndSet(o) => Some(json!({ "grant": id(&o.grant_id), "end_day": o.end_day })),
            _ => None,
        },
    },
    Entry {
        code: code::PTDH_RATE,
        name: "ptdh_rate",
        // A rating, written as the grantor's, under `grant`.
        fields: |op, _| match op {
            Op::PtdhRate(o) => {
                let mut m = rating(&o.rating);
                m.insert("grant".into(), id(&o.grant_id));
                Some(Value::Object(m))
            }
            _ => None,
        },
    },
    // ---- money, payouts and awards
    Entry {
        code: code::BALANCE_TRANSFER,
        name: "balance_transfer",
        fields: |op, _| match op {
            Op::BalanceTransfer(t) => Some(transfer(t)),
            _ => None,
        },
    },
    Entry {
        code: code::PAYOUT_SET,
        name: "payout_set",
        // `validator_key` null: the account's default route. No
        // recipients: the route goes back to the account itself.
        fields: |op, _| match op {
            Op::PayoutSet(o) => {
                let recipients: Vec<Value> = o
                    .recipients
                    .iter()
                    .map(|r| {
                        let (kind, recipient) = kind_and_account(r.kind, &r.id);
                        json!({ "kind": kind, "recipient": recipient, "bps": r.bps })
                    })
                    .collect();
                Some(json!({ "validator_key": opt_id(&o.validator_key_id), "recipients": recipients }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::PENDING_CLAIM,
        name: "pending_claim",
        fields: |op, _| match op {
            Op::PendingClaim(o) => Some(json!({ "pending": ids_list(&o.pending_ids) })),
            _ => None,
        },
    },
    Entry {
        code: code::AWARD_DELIVERY_SET,
        name: "award_delivery_set",
        fields: |op, _| match op {
            Op::AwardDeliverySet(o) => {
                Some(json!({ "mode": word(o.mode, &[(ops::MODE_AUTO, "auto"), (ops::MODE_CLAIM, "claim")]) }))
            }
            _ => None,
        },
    },
    Entry {
        code: wr::WALLET_LOCK,
        name: "wallet_lock",
        // Rule version 9: any one member locks a wallet; unlocking needs
        // the MONEY rule.
        fields: |op, _| match op {
            Op::WalletLock(l) => {
                let words = match l.action {
                    wr::LOCK => "Wallet locked",
                    wr::UNLOCK => "Wallet unlocked",
                    _ => "Wallet lock",
                };
                Some(json!({ "action": word(l.action, &[(wr::LOCK, "lock"), (wr::UNLOCK, "unlock")]), "words": words }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::VALIDATOR_SEAT_SET,
        name: "validator_seat_set",
        // Rule version 12: the wallet whose validator account may
        // hold the identity's seat, or none when the seat is cleared.
        fields: |op, _| match op {
            Op::ValidatorSeatSet(o) => Some(match o.wallet() {
                Some(w) => json!({ "account": address(&w), "words": "Validator seat set" }),
                None => json!({ "account": null, "words": "Validator seat cleared" }),
            }),
            _ => None,
        },
    },
    Entry {
        code: code::PAYMENT_HOLD,
        name: "payment_hold",
        // Rule version 17 (delayed large payments): a wallet's payment held
        // for later, the held operation's type, version and body; or a
        // cancel of one hold by its holdId, or of all (null).
        fields: |op, _| match op {
            Op::PaymentHold(o) => Some(json!({
                "action": word(o.action, &[(holds::HOLD, "hold"), (holds::CANCEL, "cancel")]),
                "held_op_type": o.op_type,
                "held_op": op_name(o.op_type),
                "held_op_version": o.op_version,
                "held_body": bytes(&o.body),
                "hold_id": opt_id(&o.hold_id),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::APPROVAL_PROVE,
        name: "approval_prove",
        // Rule version 18 (6529 Approvals v2 on Ethereum): `wallet`'s
        // approval `approval` (the body's `id`) under `kind`, the one kind
        // rule version 18 reads, proven at the held Ethereum block
        // `ethereum_block` (the body's `number`), the wallet's code read at
        // `code_block` (`codeAt`).
        fields: |op, _| match op {
            Op::ApprovalProve(o) => Some(json!({
                "wallet": address(&o.wallet),
                "kind": word(o.kind, &[(chain_tx::approvals::kind::TRANSACTION, "transaction")]),
                "approval": id(&o.id),
                "ethereum_block": big(o.number),
                "code_block": big(o.code_at),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::AWARD_CLAIM,
        name: "award_claim",
        // `all`: an amount of 0 claims all that is claimable.
        fields: |op, _| match op {
            Op::AwardClaim(o) => {
                Some(json!({ "amount": big(o.amount), "all": o.amount == 0, "max_credits": o.max_credits }))
            }
            _ => None,
        },
    }, // ---- the Ethereum input (rule version 13)
    Entry {
        code: code::EXTERNAL_CHECKPOINT_SUBMIT,
        name: "external_checkpoint_submit",
        // An Ethereum block's header held by proof: `ethereum_block` and
        // `ethereum_hash`, the header's number and keccak256 (null when the
        // bytes don't read as a header of an item count some rule version
        // takes, `AMSTERDAM_HEADER_ITEMS`, since the display has no rules;
        // the operation's checks refuse what its rules don't take); `via`,
        // how it is reached: `child`, the next block's
        // header (`child`) naming it as its parent, or `history`,
        // EIP-2935's slot at the held block `anchor`.
        fields: |op, _| match op {
            Op::ExternalCheckpointSubmit(o) => {
                let items = chain_tx::eth_proof::AMSTERDAM_HEADER_ITEMS;
                let f = chain_tx::eth_proof::header_fields(&o.header, &items).ok();
                let vias = [(etho::via::CHILD, "child"), (etho::via::HISTORY, "history")];
                Some(json!({
                    "ethereum_block": f.as_ref().map_or(Value::Null, |f| big(f.number)),
                    "ethereum_hash": f.as_ref().map_or(Value::Null, |_| id(&keccak256(&o.header))),
                    "via": word(o.via, &vias),
                    "header": bytes(&o.header),
                    "child": bytes(&o.child),
                    "anchor": if o.anchor == 0 { Value::Null } else { big(o.anchor) },
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::EXTERNAL_INPUT_SUBMIT,
        name: "external_input_submit",
        // One proof step against a held Ethereum block (`ethereum_block`):
        // `step` is what it proves, `account` (an account's fields),
        // `storage_slot` (a slot of an account proven before), `receipt`
        // (the walk to a receipt's leaf) or `receipt_part` (a part of the
        // leaf, `part` first, middle or last); `nodes` the trie nodes it
        // carries, `skip_nibbles` where it starts on the key's path;
        // `receipt` and `log` the transaction index and log position a
        // receipt's steps name.
        fields: |op, _| match op {
            Op::ExternalInputSubmit(o) => {
                use chain_tx::eth_proof::{part, trie};
                let steps = [
                    (trie::STATE, "account"),
                    (trie::STORAGE, "storage_slot"),
                    (trie::RECEIPTS, "receipt"),
                    (trie::RECEIPT_LEAF, "receipt_part"),
                ];
                let receipts = matches!(o.trie, trie::RECEIPTS | trie::RECEIPT_LEAF);
                let parts = [(part::FIRST, "first"), (part::MIDDLE, "middle"), (part::LAST, "last")];
                Some(json!({
                    "ethereum_block": big(o.number),
                    "step": word(o.trie, &steps),
                    "account": if o.account == [0; 20] { Value::Null } else { address(&o.account) },
                    "key": opt_id(&o.key),
                    "receipt": if receipts { o.tx_index().map_or(Value::Null, |i| json!(i)) } else { Value::Null },
                    "log": if receipts { json!(o.log_pos) } else { Value::Null },
                    "skip_nibbles": o.skip,
                    "nodes": o.nodes.iter().map(|n| h(n)).collect::<Vec<_>>(),
                    "line": o.line,
                    "part": if o.trie == trie::RECEIPT_LEAF { word(o.last, &parts) } else { Value::Null },
                }))
            }
            _ => None,
        },
    },
    // ---- 6529 AI's model list: the registrant is the signing wallet's
    // address account
    Entry {
        code: code::MODEL_REGISTER,
        name: "model_register",
        // `model`: the entry's ID, DerivedId of the body's CE, which a
        // listing of the same body finds again.
        fields: |op, _| match op {
            Op::ModelRegister(o) => Some(model_register(o)),
            _ => None,
        },
    },
    Entry {
        code: code::MODEL_WITHDRAW,
        name: "model_withdraw",
        fields: |op, _| match op {
            Op::ModelWithdraw(o) => Some(json!({ "model": id(&o.model_id) })),
            _ => None,
        },
    },
    // ---- 6529 AI's providers (P61 1.17): the provider is the signing
    // wallet's address account
    Entry {
        code: code::PROVIDER_REGISTER,
        name: "provider_register",
        fields: |op, _| match op {
            Op::ProviderRegister(o) => {
                Some(Value::Object(listing(o.offers, o.classes, &o.doc_cid, &o.doc_hash, &o.contact)))
            }
            _ => None,
        },
    },
    Entry {
        code: code::PROVIDER_UPDATE,
        name: "provider_update",
        // `version`: the record's version it replaces. `pause`: `keep`
        // leaves the provider taking requests or paused as it was.
        fields: |op, _| match op {
            Op::ProviderUpdate(o) => {
                let mut m = listing(o.offers, o.classes, &o.doc_cid, &o.doc_hash, &o.contact);
                m.insert("version".into(), json!(o.expected_version));
                let pauses = [(ao::pause::KEEP, "keep"), (ao::pause::PAUSE, "pause"), (ao::pause::RESUME, "resume")];
                m.insert("pause".into(), word(o.pause, &pauses));
                Some(Value::Object(m))
            }
            _ => None,
        },
    },
    Entry {
        code: code::SERVING_GRANT,
        name: "serving_grant",
        // A provider's key list. `form`: `signed`, the provider's wallet
        // signed it apart and any account posts it (case 1, with its
        // anchor, `anchor_epoch` and `anchor_mix`, an ended epoch of the
        // chain and its RANDAO mix, and its `signature`), or `own`, the
        // provider's wallet sends it itself (case 2, with
        // `post_before_s`). `provider`: the wallet the list is for;
        // `number`: the list's number, the record's grantVersion after it;
        // `key_proofs`: one for each key new to the provider.
        fields: |op, _| match op {
            Op::ServingGrant(g) => {
                let (form, key_proofs, key_count, post_before) = match g {
                    ServingGrant::Post(b) => ("signed", &b.key_proofs, b.key_count, b.post_before),
                    ServingGrant::Own(b) => ("own", &b.key_proofs, b.key_count, b.post_before),
                };
                let mut m = Map::new();
                m.insert("form".into(), json!(form));
                m.insert("provider".into(), address(g.account()));
                m.insert("number".into(), big(g.auth_version()));
                m.insert("keys".into(), ids_list(g.keys()));
                m.insert("key_proofs".into(), key_proofs.iter().map(|p| json!(h(p))).collect());
                m.insert("key_count".into(), json!(key_count));
                m.insert("post_before".into(), json!(post_before));
                match g {
                    ServingGrant::Post(b) => {
                        m.insert("anchor_epoch".into(), big(b.anchor_epoch));
                        m.insert("anchor_mix".into(), id(&b.anchor_mix));
                        m.insert("signature".into(), bytes(&b.signature));
                    }
                    ServingGrant::Own(b) => {
                        m.insert("post_before_s".into(), json!(b.post_before_seconds));
                    }
                }
                Some(Value::Object(m))
            }
            _ => None,
        },
    },
    // ---- 6529 AI's paid channels (P61 "6529 AI's paid channels: rule
    // version 15"): each signed by a wallet, its address account; the
    // buyer opens a channel, its provider claims from it, either side
    // closes it
    Entry {
        code: code::CHANNEL_OPEN,
        name: "channel_open",
        // `channel`: the ID its handler gives it, ObjectId(txId, 0,
        // CHANNEL). `voucher_key`: an address for a secp256k1 key (key
        // type 1), an Ed25519 public key for key type 2.
        fields: |op, tx| match op {
            Op::ChannelOpen(o) => Some(json!({
                "channel": made(tx, 0, kind::CHANNEL),
                "provider": account(&o.provider),
                "amount": big(o.amount),
                "expires_at": o.expires_at,
                "voucher_key_type": o.key_type,
                "voucher_key_type_name": word(o.key_type, &KEY_TYPES),
                "voucher_key": if o.key_type == ach::KEY_SECP256K1 { account(&o.key) } else { id(&o.key) },
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CHANNEL_CLAIM,
        name: "channel_claim",
        // The voucher's own fields: `cumulative`, what the buyer owes on
        // the channel in all; `increase`, what this voucher adds to the
        // last; `seq`, its number; `last_receipt`, null for none; and the
        // voucher key's `signature`.
        fields: |op, _| match op {
            Op::ChannelClaim(o) => Some(json!({
                "channel": id(&o.channel_id),
                "cumulative": big(o.cumulative),
                "increase": big(o.increase),
                "seq": big(o.seq),
                "last_receipt": opt_id(&o.last_receipt),
                "issued_at": o.issued_at,
                "signature": bytes(&o.signature),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CHANNEL_CLOSE_COOP,
        name: "channel_close_coop",
        // `final_paid`: what the provider takes in all. Each side's
        // signature, null where that side sends it unsigned.
        fields: |op, _| match op {
            Op::ChannelCloseCoop(o) => Some(json!({
                "channel": id(&o.channel_id),
                "final_paid": big(o.final_paid),
                "payer_sig": bytes(&o.payer_sig),
                "provider_sig": bytes(&o.provider_sig),
                "valid_until": o.valid_until,
            })),
            _ => None,
        },
    },
    // ---- founder-run champions (P61 "Founder-run champions: rule version
    // 17"): the founder, the header's principal, makes an identity it runs
    // a champion and changes it; the champion's one wallet sets the roots
    // of its knowledge stores
    Entry {
        code: code::CHAMPION_CREATE,
        name: "champion_create",
        // `daily_out_cap`: the most the champion sends in one UTC day, fees
        // included. `consent`: the champion's wallet's signature.
        fields: |op, _| match op {
            Op::ChampionCreate(o) => Some(json!({
                "champion": account(&o.champion),
                "charter_hash": id(&o.charter_hash),
                "daily_out_cap": big(o.daily_out_cap),
                "consent": bytes(&o.consent),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CHAMPION_LIST,
        name: "champion_list",
        fields: |op, _| match op {
            Op::ChampionList(o) => Some(json!({
                "champion":account(&o.champion), "term":o.term, "seat_table":id(&o.seat_table),
                "attempt":o.attempt, "step":o.step, "turn":o.turn, "digest":id(&o.digest), "mark":o.mark,
                "sender_day":o.sender_day, "sender_index":o.sender_index, "seats":bytes(&o.seats),
                "out":bytes(&o.out), "endorsers":bytes(&o.endorsers), "signature":bytes(&o.signature),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CHAMPION_RELEASE,
        name: "champion_release",
        fields: |op, _| match op {
            Op::ChampionRelease(o) => Some(json!({"champion":account(&o.champion)})),
            _ => None,
        },
    },
    Entry {
        code: code::STORE_ROOT_SET,
        name: "store_root_set",
        // One of the champion's stores, 0 to 3, and its root's `version`,
        // 1 for the store's first; `encrypted` when its files are.
        fields: |op, _| match op {
            Op::StoreRootSet(o) => Some(json!({
                "store": o.store,
                "flags": o.flags,
                "flag_names": flag_names(u16::from(o.flags), &[(u16::from(ch::STORE_ENCRYPTED), "encrypted")]),
                "version": o.version,
                "cid": bytes(&o.cid),
                "size_bytes": big(o.size_bytes),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CHAMPION_UPDATE,
        name: "champion_update",
        // What `fields` names changes (`field_names`); a charter hash or a
        // cap it doesn't name is null. `pause`: `keep` leaves the champion
        // paused or not as it was.
        fields: |op, _| match op {
            Op::ChampionUpdate(o) => {
                let bits = [
                    (u16::from(ch::UPDATE_CHARTER), "charter_hash"),
                    (u16::from(ch::UPDATE_CAP), "daily_out_cap"),
                    (u16::from(ch::UPDATE_PAUSED), "paused"),
                ];
                let pause = if o.fields & ch::UPDATE_PAUSED == 0 {
                    json!("keep")
                } else {
                    word(o.paused, &[(1, "pause"), (0, "resume")])
                };
                Some(json!({
                    "champion": account(&o.champion),
                    "fields": o.fields,
                    "field_names": flag_names(u16::from(o.fields), &bits),
                    "charter_hash": opt_id(&o.charter_hash),
                    "daily_out_cap": if o.daily_out_cap == 0 { Value::Null } else { big(o.daily_out_cap) },
                    "pause": pause,
                }))
            }
            _ => None,
        },
    },
    // ---- escrow (P61 "Escrow: rule version 11")
    Entry {
        code: code::ESCROW_CREATE,
        name: "escrow_create",
        // `escrow`: the ID its handler gives it. `controller` null for a
        // prize, which nobody controls; `decision` and `result_time` null
        // for a held payment; `refund_to` null for the funder; a payout's
        // `payee` null for a prize's place, which pays that place's winner.
        fields: |op, tx| match op {
            Op::EscrowCreate(o) => {
                let (controller_kind, controller) = match o.controller_kind {
                    eo::controller::NONE => (Value::Null, Value::Null),
                    k => kind_and_account(k, &o.controller),
                };
                let template = u8::try_from(o.template).map_or(Value::Null, |t| word(t, &ESCROW_TEMPLATES));
                let payouts: Vec<Value> = o
                    .payouts
                    .iter()
                    .map(|p| json!({ "rank": p.rank, "payee": opt_address(&p.payee), "amount": big(p.amount) }))
                    .collect();
                Some(json!({
                    "escrow": made(tx, 0, kind::ESCROW),
                    "template": template,
                    "asset": id(&o.asset_id),
                    "target": big(o.target),
                    "initial_amount": big(o.initial_amount),
                    "controller_kind": controller_kind,
                    "controller": controller,
                    "decision": opt_id(&o.decision_id),
                    "result_time": if o.result_time == 0 { Value::Null } else { json!(o.result_time) },
                    "deadline": o.deadline,
                    "refund_to": opt_address(&o.refund_to),
                    "payouts": payouts,
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::ESCROW_FUND,
        name: "escrow_fund",
        fields: |op, _| match op {
            Op::EscrowFund(o) => Some(json!({ "escrow": id(&o.escrow_id), "amount": big(o.amount) })),
            _ => None,
        },
    },
    Entry {
        code: code::ESCROW_RELEASE,
        name: "escrow_release",
        fields: |op, _| match op {
            Op::EscrowRelease(o) => Some(json!({ "escrow": id(&o.escrow_id) })),
            _ => None,
        },
    },
    Entry {
        code: code::ESCROW_REFUND,
        name: "escrow_refund",
        fields: |op, _| match op {
            Op::EscrowRefund(o) => Some(json!({ "escrow": id(&o.escrow_id) })),
            _ => None,
        },
    },
    Entry {
        code: code::ESCROW_CANCEL,
        name: "escrow_cancel",
        fields: |op, _| match op {
            Op::EscrowCancel(o) => Some(json!({ "escrow": id(&o.escrow_id) })),
            _ => None,
        },
    },
    // ---- fee sponsors (P61 "Fee sponsors: rule version 11")
    Entry {
        code: code::FEE_SPONSOR_SET,
        name: "fee_sponsor_set",
        // `allowance`: the ID its handler gives it. `per_beneficiary_cap`
        // and `per_beneficiary_day_cap` are "0" for none, as the body has
        // them.
        fields: |op, tx| match op {
            Op::FeeSponsorSet(o) => {
                let bits = [
                    (u16::from(so::flags::COVERS_FAILURES), "covers_failures"),
                    (u16::from(so::flags::ALLOWS_TIPS), "allows_tips"),
                ];
                Some(json!({
                    "allowance": made(tx, 0, kind::SPONSOR_ALLOWANCE),
                    "beneficiaries": members(&o.beneficiaries),
                    "ops": o.ops.iter().map(|c| op_name(*c)).collect::<Vec<_>>(),
                    "per_action_cap": big(o.per_action_cap),
                    "per_beneficiary_cap": big(o.per_beneficiary_cap),
                    "total_cap": big(o.total_cap),
                    "per_beneficiary_day_cap": big(o.per_beneficiary_day_cap),
                    "per_beneficiary_day_fail_cap": big(o.per_beneficiary_day_fail_cap),
                    "flags": o.flags,
                    "flag_names": flag_names(u16::from(o.flags), &bits),
                    "expires_at": o.expires_at,
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::FEE_SPONSOR_REVOKE,
        name: "fee_sponsor_revoke",
        fields: |op, _| match op {
            Op::FeeSponsorRevoke(o) => Some(json!({ "allowance": id(&o.allowance_id) })),
            _ => None,
        },
    },
    // P61 "Batch payments" (rule version 18): each output's address and
    // amount in the body's order, and their total.
    Entry {
        code: code::BATCH_TRANSFER,
        name: "batch_transfer",
        fields: |op, _| match op {
            Op::BatchTransfer(o) => {
                let pay = |to: &[u8; 20], amount: u128| json!({ "recipient": address(to), "amount": big(amount) });
                let outputs: Vec<Value> = o.outputs.iter().map(|x| pay(&x.to, x.amount)).collect();
                Some(json!({ "asset": id(&o.asset_id), "outputs": outputs, "total": o.sum().map(big) }))
            }
            _ => None,
        },
    },
    // A pool transaction records the signed quantities in base units.
    // Swap output and refunds are determined later in the block.
    Entry {
        code: code::POOL_CREATE,
        name: "pool_create",
        fields: |op, tx| match op {
            Op::PoolCreate(o) => Some(json!({
                "pool": id(&chain_tx::pool_ops::pool_id(tx.tx_id)),
                "asset_a": id(&o.asset_a), "asset_b": id(&o.asset_b),
                "amount_a": big(o.amount_a), "amount_b": big(o.amount_b), "fee_bps": o.fee_bps,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POOL_ADD_LIQUIDITY,
        name: "pool_add_liquidity",
        fields: |op, _| match op {
            Op::PoolAddLiquidity(o) => Some(json!({
                "pool": id(&o.pool_id), "max_a": big(o.max_a), "max_b": big(o.max_b),
                "min_shares": big(o.min_shares),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POOL_REMOVE_LIQUIDITY,
        name: "pool_remove_liquidity",
        fields: |op, _| match op {
            Op::PoolRemoveLiquidity(o) => Some(json!({
                "pool": id(&o.pool_id), "shares": big(o.shares), "min_a": big(o.min_a), "min_b": big(o.min_b),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POOL_SWAP,
        name: "pool_swap",
        fields: |op, _| match op {
            Op::PoolSwap(o) => Some(json!({
                "pool": id(&o.pool_id), "asset_in": id(&o.asset_in),
                "amount_in": big(o.amount_in), "min_out": big(o.min_out),
            })),
            _ => None,
        },
    },
    // ---- created assets (rule version 12)
    Entry {
        code: code::ASSET_CREATE,
        name: "asset_create",
        // `asset`: the asset it makes, ObjectId(txId, 0, ASSET). `supply`:
        // "fixed", the cap issued at once and no controller, or "capped",
        // more issued later up to the cap.
        fields: |op, tx| match op {
            Op::AssetCreate(o) => Some(json!({
                "asset": made(tx, 0, kind::ASSET),
                "symbol": o.symbol,
                "decimals": o.decimals,
                "cap": big(o.cap),
                "supply": word(o.supply_mode, &[(aso::supply::FIXED, "fixed"), (aso::supply::CAPPED, "capped")]),
                "initial_supply": big(o.initial_supply),
                "metadata_cid": bytes(&o.metadata_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::ASSET_MINT,
        name: "asset_mint",
        fields: |op, _| match op {
            Op::AssetMint(o) => {
                let (kind, recipient) = kind_and_account(o.recipient_kind, &o.recipient);
                Some(json!({
                    "asset": id(&o.asset_id),
                    "amount": big(o.amount),
                    "recipient": recipient,
                    "recipient_kind": kind,
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::ASSET_BURN,
        name: "asset_burn",
        fields: |op, _| match op {
            Op::AssetBurn(o) => Some(json!({ "asset": id(&o.asset_id), "amount": big(o.amount) })),
            _ => None,
        },
    },
    // ---- the bridge (rule version 18, P61 1.26)
    Entry {
        code: code::BRIDGE_LOCK,
        name: "bridge_lock",
        // `recipient`: the Ethereum address the wrapped tokens are minted
        // to, from its word.
        fields: |op, _| match op {
            Op::BridgeLock(o) => Some(bridge_fields(&o.line_id, o.amount, &o.recipient)),
            _ => None,
        },
    },
    Entry {
        code: code::BRIDGE_BURN,
        name: "bridge_burn",
        // `recipient`: the Ethereum address the escrow pays.
        fields: |op, _| match op {
            Op::BridgeBurn(o) => Some(bridge_fields(&o.line_id, o.amount, &o.recipient)),
            _ => None,
        },
    },
    Entry {
        code: code::BRIDGE_REFUND,
        name: "bridge_refund",
        // `transfer`: the transfer's number, which ends with nothing
        // delivered.
        fields: |op, _| match op {
            Op::BridgeRefund(o) => Some(json!({ "transfer": big(o.n) })),
            _ => None,
        },
    },
    // ---- the decision export and the delivery jobs (rule version 18, P61
    // 1.31): a decision's result into the outbox, and the bounties on its
    // pending entries.
    Entry {
        code: code::DECISION_EXPORT,
        name: "decision_export",
        // `at`: the result's scheduled time, D.
        fields: |op, _| match op {
            Op::DecisionExport(o) => Some(json!({ "decision": id(&o.decision_id), "at": big(o.d) })),
            _ => None,
        },
    },
    Entry {
        code: code::DELIVERY_JOB_FUND,
        name: "delivery_job_fund",
        // `entry`: the outbox entry's index; the bounty rises from `start`
        // to `max` over `rise_seconds`.
        fields: |op, _| match op {
            Op::DeliveryJobFund(o) => Some(json!({
                "entry": big(o.index),
                "start": big(o.start_amount),
                "max": big(o.max_amount),
                "rise_seconds": o.rise_sec,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::DELIVERY_FEE_CLAIM,
        name: "delivery_fee_claim",
        fields: |op, _| match op {
            Op::DeliveryFeeClaim(o) => Some(json!({ "job": id(&o.job_id) })),
            _ => None,
        },
    },
    Entry {
        code: code::DELIVERY_JOB_SETTLE,
        name: "delivery_job_settle",
        fields: |op, _| match op {
            Op::DeliveryJobSettle(o) => Some(json!({ "job": id(&o.job_id) })),
            _ => None,
        },
    },
    // ---- the 6529 NFT (rule version 12). An identity makes collections
    // and works, adds classes, accepts and mints; the holding wallet sends,
    // burns and takes what waits for it, at principal zero. `serial` 0 is
    // a pooled class's units; a quantity is a decimal string.
    Entry {
        code: code::COLLECTION_CREATE,
        name: "collection_create",
        // `collection`: the collection it makes, ObjectId(txId, 0,
        // COLLECTION). `bans`: the powers no work in it may list.
        fields: |op, tx| match op {
            Op::CollectionCreate(o) => Some(json!({
                "collection": made(tx, 0, kind::COLLECTION),
                "conservation_tier": word(o.conservation_tier, &TIERS),
                "delay_days": o.delay_days,
                "bans": o.bans.0.iter().map(|p| word(*p, &POWERS)).collect::<Vec<Value>>(),
                "metadata_cid": bytes(&o.metadata_cid),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::WORK_CREATE,
        name: "work_create",
        // `work`: the draft it makes, ObjectId(txId, 0, WORK), which opens
        // once each creator accepts. `collection` null: it stands alone.
        fields: |op, tx| match op {
            Op::WorkCreate(o) => Some(json!({
                "work": made(tx, 0, kind::WORK),
                "collection": opt_id(&o.collection_id),
                "has_controller": o.has_controller == 1,
                "creators": o.creators.iter().map(account).collect::<Vec<Value>>(),
                "content_root": id(&o.content_root),
                "manifest_hash": id(&o.manifest_hash),
                "content_cid": bytes(&o.content_cid),
                "storage": word(o.storage_grade, &STORAGE_GRADES),
                "mutability": word(o.mutability, &MUTABILITIES),
                "conservation_tier": word(o.conservation_tier, &TIERS),
                "floor": o.floor,
                "rights": json!({
                    "basis": word(o.rights.basis, &RIGHTS_BASES),
                    "licensor": opt_account(&o.rights.licensor),
                    "from_ms": o.rights.from_ms,
                    "to_ms": o.rights.to_ms,
                    "instrument": opt_id(&o.rights.instrument),
                    "grants": o.rights.grants,
                    "widen_mask": o.rights.widen_mask,
                }),
                "powers": o.powers.iter().map(|p| json!({
                    "power": word(p.power, &POWERS),
                    "holder": word(p.holder, &[(no::holder::CREATOR, "creator"), (no::holder::CONTROLLER, "controller")]),
                    "rule": word(p.rule, &[(no::rule::NONE, "none"), (no::rule::PRIMARY, "primary")]),
                })).collect::<Vec<Value>>(),
                "delay_days": o.delay_days,
                "primary_split": shares(&o.primary_split),
                "resale_split": shares(&o.resale_split),
                "no_export": o.no_export == 1,
                "re_edition_of": opt_id(&o.re_edition_of),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::NFT_MINT,
        name: "nft_mint",
        // `quantity`: the entries' sum. An entry to a wallet that had never
        // signed waits there for it to take (the block's events say which).
        fields: |op, _| match op {
            Op::NftMint(o) => {
                let mints: Vec<Value> = o
                    .mints
                    .iter()
                    .map(|m| {
                        let (kind, recipient) = kind_and_account(m.recipient_kind, &m.recipient);
                        json!({ "recipient": recipient, "recipient_kind": kind, "quantity": big(m.quantity) })
                    })
                    .collect();
                let total: u128 = o.mints.iter().map(|m| u128::from(m.quantity)).sum();
                Some(json!({
                    "work": id(&o.work_id),
                    "class_index": o.class_index,
                    "mints": mints,
                    "quantity": big(total),
                    "pay": big(o.pay),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::NFT_TRANSFER,
        name: "nft_transfer",
        // `from`: the holding wallet that signs. Units to a wallet that had
        // never signed wait there for it to take.
        fields: |op, tx| match op {
            Op::NftTransfer(o) => {
                let (kind, recipient) = kind_and_account(o.recipient_kind, &o.recipient);
                Some(json!({
                    "work": id(&o.work_id),
                    "class_index": o.class_index,
                    "serial": big(o.serial),
                    "quantity": big(o.quantity),
                    "from": signing_wallet(tx.header),
                    "recipient": recipient,
                    "recipient_kind": kind,
                    "as_receipt": o.as_receipt == 1,
                    "fee": big(o.fee),
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::NFT_BURN,
        name: "nft_burn",
        fields: |op, tx| match op {
            Op::NftBurn(o) => Some(json!({
                "work": id(&o.work_id),
                "class_index": o.class_index,
                "serial": big(o.serial),
                "quantity": big(o.quantity),
                "from": signing_wallet(tx.header),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CREATOR_ACCEPT,
        name: "creator_accept",
        // `accept` false: the creator refuses, and the draft is deleted.
        fields: |op, _| match op {
            Op::CreatorAccept(o) => Some(json!({
                "work": id(&o.work_id),
                "manifest_hash": id(&o.manifest_hash),
                "class_count": o.class_count,
                "floor": o.floor,
                "accept": o.accept == no::accept::ACCEPT,
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CLASS_ADD,
        name: "class_add",
        // A class's index is the work's next, which its handler assigns;
        // the body doesn't carry it. `resale` null: no resale terms.
        fields: |op, _| match op {
            Op::ClassAdd(o) => {
                let r = &o.resale;
                let resale = if r.base == no::resale_base::NONE {
                    Value::Null
                } else {
                    json!({
                        "base": word(r.base, &[(no::resale_base::PRICE, "price"), (no::resale_base::GAIN, "gain"), (no::resale_base::NEW_HIGH, "new_high")]),
                        "rate_bps": r.rate_bps,
                        "price_rate_bps": r.price_rate_bps,
                        "min_per_sale": big(r.min_per_sale),
                        "max_per_sale": big(r.max_per_sale),
                        "term_end_ms": r.term_end_ms,
                    })
                };
                Some(json!({
                    "work": id(&o.work_id),
                    "role": word(o.role, &NFT_ROLES),
                    "variation": word(o.variation, &[(no::variation::IDENTICAL, "identical")]),
                    "supply": word(o.supply_rule, &[(no::supply::FIXED, "fixed"), (no::supply::WINDOW, "window"), (no::supply::MARKET, "market"), (no::supply::DECISION, "decision")]),
                    "cap": big(o.cap),
                    "start_ms": o.start_ms,
                    "end_ms": o.end_ms,
                    "decision": opt_id(&o.decision_id),
                    "units_per_award": big(o.units_per_award),
                    "numbering": word(o.numbering, &[(no::numbering::NONE, "pooled"), (no::numbering::AT_MINT, "numbered")]),
                    "binding": word(o.binding, &[(no::binding::FREE, "free"), (no::binding::IDENTITY, "identity")]),
                    "sale": word(o.sale_handler, &[(no::sale::NONE, "none"), (no::sale::FIXED_PRICE, "fixed_price"), (no::sale::UNIFORM, "uniform")]),
                    "price": big(o.price),
                    "gift": word(o.gift_rule, &[(no::gift::FREE, "free"), (no::gift::FALLBACK, "fallback"), (no::gift::NONE, "none")]),
                    "gift_fee": big(o.gift_fee),
                    "sale_floor": big(o.sale_floor),
                    "resale": resale,
                    "per_mint_max": o.per_mint_max,
                }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::RECEIPT_ACCEPT,
        name: "receipt_accept",
        // `taker`: the wallet that signs, which the receipt waited for.
        fields: |op, tx| match op {
            Op::ReceiptAccept(o) => {
                Some(json!({ "receipt": id(&o.receipt_id), "taker": signing_wallet(tx.header), "fee": big(o.fee) }))
            }
            _ => None,
        },
    },
    // Rule version 18: the 6529 NFT's content changes. An identity gives up
    // a work's EDIT power, offers a new version of a PROPOSE work or begins
    // its freeze, and undoes a pending ending or freeze from another of its
    // wallets; the holding wallet takes an offered version, at principal
    // zero. An ending and a freeze take effect after the work's delay.
    Entry {
        code: code::POWER_RENOUNCE,
        name: "power_renounce",
        // `creator` null: the power's holder gives it up; else the index,
        // in the work's creators, of the creator whose standing right ends
        // it.
        fields: |op, _| match op {
            Op::PowerRenounce(o) => Some(json!({
                "object_kind": word(o.object_kind, &CONTENT_OBJECTS),
                "object": id(&o.object_id),
                "power": word(o.power, &CONTENT_POWERS),
                "creator": creator_index(o.creator),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CONTENT_SET,
        name: "content_set",
        // An offer's version is the work's next, which its handler assigns;
        // the body doesn't carry it. A freeze's hashes and Cid are empty.
        fields: |op, _| match op {
            Op::ContentSet(o) => Some(json!({
                "work": id(&o.work_id),
                "act": word(o.act, &[(cto::act::OFFER, "offer"), (cto::act::FREEZE, "freeze")]),
                "manifest_hash": opt_id(&o.manifest_hash),
                "content_root": opt_id(&o.content_root),
                "content_cid": bytes(&o.content_cid),
                "note_hash": opt_id(&o.note_hash),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::POWER_CANCEL,
        name: "power_cancel",
        // `undoes`: the pending act, its body's slot. `power`: an ending's
        // power, its body's index, else null. `creator` as POWER_RENOUNCE's:
        // null for the sender's own act.
        fields: |op, _| match op {
            Op::PowerCancel(o) => Some(json!({
                "object_kind": word(o.object_kind, &CONTENT_OBJECTS),
                "object": id(&o.object_id),
                "undoes": word(o.slot, &CANCEL_SLOTS),
                "power": if o.slot == cto::slot::POWER { word(o.index, &CONTENT_POWERS) } else { Value::Null },
                "creator": creator_index(o.creator),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::CONTENT_ACCEPT,
        name: "content_accept",
        // `holder`: the wallet that signs. `serial` 0: its pooled units of
        // the class. `content_version`: the version it takes.
        fields: |op, tx| match op {
            Op::ContentAccept(o) => Some(json!({
                "work": id(&o.work_id),
                "class_index": o.class_index,
                "serial": big(o.serial),
                "content_version": o.version,
                "holder": signing_wallet(tx.header),
            })),
            _ => None,
        },
    },
    // Rule version 14: the 6529 NFT market. The selling or buying wallet
    // signs at principal zero, so `maker` and `buyer` are the signing
    // wallet. A price, a fee's flat part and a limit are amounts in the
    // currency's base units; `serial` 0 is a pooled class.
    Entry {
        code: code::ORDER_CREATE,
        name: "order_create",
        // `order`: the listing it stores, ObjectId(txId, 0, ORDER).
        fields: |op, tx| match op {
            Op::OrderCreate(o) => Some(json!({
                "order": made(tx, 0, kind::ORDER),
                "maker": signing_wallet(tx.header),
                "side": word(o.side, &ORDER_SIDES),
                "work": id(&o.work_id),
                "class_index": o.class_index,
                "serial": big(o.serial),
                "quantity": big(o.quantity),
                "unit_price": big(o.unit_price),
                "end_unit_price": big(o.end_unit_price),
                "pay_asset": id(&o.pay_asset),
                "start_ms": o.start_ms,
                "expires_ms": o.expires_ms,
                "taker": opt_account(&o.taker),
                "maker_fee": market_fee(&o.maker_fee),
                "bind": id(&o.bind),
                "min_keep": big(o.min_keep),
            })),
            _ => None,
        },
    },
    Entry {
        code: code::ORDER_CANCEL,
        name: "order_cancel",
        fields: |op, _| match op {
            Op::OrderCancel(o) => {
                let orders: Vec<Value> = o
                    .orders
                    .iter()
                    .map(|e| {
                        json!({
                            "form": word(e.form, &CANCEL_FORMS),
                            "order": id(&e.reference),
                            "start_ms": e.start_ms,
                            "expires_ms": e.expires_ms,
                        })
                    })
                    .collect();
                Some(json!({ "orders": orders }))
            }
            _ => None,
        },
    },
    Entry {
        code: code::ORDER_FILL,
        name: "order_fill",
        // Held for its block's clearing step: what it bought, and at what
        // price, is in its block, not in its body.
        fields: |op, tx| match op {
            Op::OrderFill(o) => Some(json!({
                "order": id(&o.order_ref),
                "buyer": signing_wallet(tx.header),
                "quantity": big(o.quantity),
                "serial": big(o.serial),
                "limit": big(o.limit),
                "taker_fee": market_fee(&o.taker_fee),
                "signed_order": bytes(&o.signed),
                "co_signatures": o.co_sigs.len(),
            })),
            _ => None,
        },
    },
];

/// A lock's or a burn's fields: the line, the amount and the Ethereum
/// recipient, an address when its word holds one, else the word.
fn bridge_fields(line_id: &B32, amount: u128, recipient: &B32) -> Value {
    let to = word_address(recipient).map_or_else(|| json!(h32(recipient)), |a| address(&a));
    json!({ "line": id(line_id), "amount": big(amount), "recipient": to })
}

/// A conservation tier's word.
const TIERS: [(u8, &str); 4] = [
    (no::tier::UNDECLARED, "undeclared"),
    (no::tier::MUSEUM_GRADE, "museum_grade"),
    (no::tier::MUSEUM_GRADE_LITE, "museum_grade_lite"),
    (no::tier::CONSERVATION_WAIVED, "waived"),
];

/// A power's word (P68 4).
const POWERS: [(u8, &str); 13] = [
    (no::power::MINT, "mint"),
    (no::power::ADD_CLASS, "add_class"),
    (no::power::ADD_WORK, "add_work"),
    (no::power::EDIT, "edit"),
    (no::power::CONSERVE, "conserve"),
    (no::power::STATE, "state"),
    (no::power::ROYALTY, "royalty"),
    (no::power::LICENSE, "license"),
    (no::power::REVOKE, "revoke"),
    (no::power::FREEZE, "freeze"),
    (no::power::RECOVER, "recover"),
    (no::power::BIND_RELEASE, "bind_release"),
    (no::power::ATTEST_SET, "attest_set"),
];

/// A work's mode: FROZEN, or from rule version 18 PROPOSE, whose EDIT
/// power's holder offers new versions.
const MUTABILITIES: [(u8, &str); 2] = [(no::mutability::FROZEN, "frozen"), (no::mutability::PROPOSE, "propose")];

/// What a content change names (its `objectKind`): a work, the one kind
/// rule version 18 opens; any other reads as null.
const CONTENT_OBJECTS: [(u8, &str); 1] = [(cto::object_kind::WORK, "work")];

/// The powers a content change names: EDIT, the one rule version 18
/// opens; any other reads as null.
const CONTENT_POWERS: [(u8, &str); 1] = [(no::power::EDIT, "edit")];

/// A POWER_CANCEL's slot: the pending act it undoes, of the two rule
/// version 18 opens; any other reads as null.
const CANCEL_SLOTS: [(u8, &str); 2] = [(cto::slot::POWER, "power_ending"), (cto::slot::MODE_FREEZE, "freeze")];

/// A content change's `creator`: null for 255, the holder's own path or
/// the sender's own act; else an index in the work's creators.
fn creator_index(c: u8) -> Value {
    if c == cto::HOLDER_PATH {
        Value::Null
    } else {
        json!(c)
    }
}

/// A work's storage grade's word.
const STORAGE_GRADES: [(u8, &str); 3] = [
    (no::storage_grade::STORED, "stored"),
    (no::storage_grade::EXTERNAL, "external"),
    (no::storage_grade::ON_CHAIN, "on_chain"),
];

/// A rights statement's basis (P68 7.1).
const RIGHTS_BASES: [(u8, &str); 6] =
    [(1, "copyright"), (2, "license"), (3, "statute"), (4, "public_domain"), (5, "contract"), (6, "unspecified")];

/// A class's role (P68 2.2): rule version 12 opens 1 to 8.
const NFT_ROLES: [(u8, &str); 8] = [
    (no::role::ORIGINAL, "original"),
    (2, "artist_proof"),
    (3, "printer_proof"),
    (4, "hors_commerce"),
    (5, "bon_a_tirer"),
    (6, "trial_proof"),
    (no::role::EDITION, "edition"),
    (no::role::OPEN, "open_edition"),
];

/// A work's split: each share's wallet and its basis points.
fn shares(v: &[no::Share]) -> Value {
    v.iter()
        .map(|s| {
            let (kind, recipient) = kind_and_account(s.recipient_kind, &s.recipient);
            json!({ "recipient": recipient, "recipient_kind": kind, "bps": s.bps })
        })
        .collect()
}

/// An order's side.
const ORDER_SIDES: [(u8, &str); 3] = [(mo::side::SELL, "sell"), (mo::side::BUY, "buy"), (mo::side::SWAP, "swap")];

/// An ORDER_CANCEL entry's form.
const CANCEL_FORMS: [(u8, &str); 2] = [(mo::form::STORED, "stored"), (mo::form::SIGNED, "signed")];

/// A marketplace fee: `null` for none (a zero recipient).
fn market_fee(f: &mo::Fee) -> Value {
    if f.recipient == [0; 32] {
        return Value::Null;
    }
    json!({ "recipient": account(&f.recipient), "bps": f.bps, "flat": big(f.flat) })
}

// ------------------------------------------------------------ reading

/// The row of operation code `c`.
pub fn entry(c: u16) -> Option<&'static Entry> {
    ENTRIES.iter().find(|e| e.code == c)
}

/// A decoded transaction's operation: its row's name and fields. `None`
/// for an opVersion other than 1, but POLICY_SET's and RECOVERY_START's 2
/// (a wallet's, rule version 9) and proposal actions' three forms
/// (PROPOSAL_CREATE 2, PROPOSAL_APPROVE 3 and PROPOSAL_EXECUTE 3, rule
/// version 15), an operation with no row, and a body chain-tx has no
/// typed form of.
pub fn op_of(tx: &SignedTx, tx_id: &B32) -> Option<TxOp> {
    op_of_in(tx, tx_id, None)
}

fn op_of_in(tx: &SignedTx, tx_id: &B32, active: Option<&chain_tx::rules::Rules>) -> Option<TxOp> {
    if chain_tx::champion_keys::OPS.contains(&tx.op_type)
        && !chain_tx::versions::definition(tx.header.rule_version)?.runs(tx.op_type, tx.op_version)
    {
        return None;
    }
    // The typed data checks the signed rule version and operation pair.
    if let Some(row) = chain_tx::devnet::row(tx.op_type) {
        let data = match active {
            Some(rules) => crate::send::review_data(tx, rules)?,
            None => crate::send::typed_data(tx)?,
        };
        let fields = data["message"]["body"].as_object()?.clone();
        return Some(TxOp { kind: row.name.to_ascii_lowercase(), fields });
    }
    let wallet_v2 = tx.op_version == wr::OP_VERSION_2 && matches!(tx.op_type, code::POLICY_SET | code::RECOVERY_START);
    // Read at any rule version: a block before rule version 15 never
    // holds one, as step 1 refuses them there.
    let proposal_form = chain_tx::proposal_actions::OPS.contains(&(tx.op_type, tx.op_version));
    let network_form = chain_tx::network::OPS.contains(&(tx.op_type, tx.op_version));
    if tx.op_version != 1 && !wallet_v2 && !proposal_form && !network_form {
        return None;
    }
    let e = entry(tx.op_type)?;
    let op = Op::from_value(tx.op_type, &tx.body)?;
    if let Op::NetworkCreate(o) = &op {
        if o.action.pair == chain_tx::network::OUTBOUND {
            let rules = active?;
            if tx.network_id != rules.network_id || tx.header.rule_version != rules.version {
                return None;
            }
            o.check(rules).ok()?;
        }
    }
    match (e.fields)(&op, &Tx { header: &tx.header, tx_id })? {
        Value::Object(fields) => Some(TxOp { kind: e.name.into(), fields }),
        _ => None,
    }
}

/// Who signed a transaction: one entry per signature, in order. The first
/// is the signer, whose key the header names; the others are named by
/// their role alone.
pub fn signers_of(tx: &SignedTx) -> Vec<TxSigner> {
    let header = &tx.header;
    tx.signatures
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let role = match s.role {
                ROLE_SIGNER => SignerRole::Signer,
                ROLE_SPONSOR => SignerRole::Sponsor,
                ROLE_COSIGNER => SignerRole::Cosigner,
                ROLE_JOINER => SignerRole::Joiner,
                ROLE_MERGE_SOURCE => SignerRole::MergeSource,
                wr::ROLE_NEW_SIGNER => SignerRole::NewSigner,
                _ => SignerRole::Unknown,
            };
            if i > 0 {
                return TxSigner {
                    role,
                    key_type: s.key_type,
                    key_id: None,
                    wallet: None,
                    session_key: None,
                    grant: None,
                };
            }
            let session = header.is_session_key();
            let wallet_key = !session && matches!(header.key_type, 1 | 3 | 5 | 6 | KEY_TYPE_DELEGATE);
            let as_address = || word_address(&header.key_id).map(|a| h(&a));
            TxSigner {
                role,
                key_type: header.key_type,
                key_id: Some(h32(&header.key_id)),
                wallet: if wallet_key { as_address() } else { None },
                session_key: match (session, header.key_type) {
                    (false, _) => None,
                    (true, 1) => as_address(),
                    (true, _) => Some(h32(&header.key_id)),
                },
                grant: (header.auth_ref != [0; 32]).then(|| h32(&header.auth_ref)),
            }
        })
        .collect()
}

/// A TXS item's operation and signers, when it decodes and is the
/// transaction `tx_id`; `None` otherwise (a damaged copy, or another
/// transaction at that place).
pub fn read(item: &[u8], tx_id: &B32) -> Option<(Option<TxOp>, Vec<TxSigner>)> {
    let tx = SignedTx::decode(item).ok()?;
    if tx.tx_id().ok()? != *tx_id {
        return None;
    }
    Some((op_of(&tx, tx_id), signers_of(&tx)))
}

/// Restrict the extra wire schemas to this selected block and its own rules.
/// Replaying a request here says nothing about today's authority or balance.
pub(crate) fn read_indexed(
    item: &[u8],
    tx_id: &B32,
    code: u16,
    active: Option<&chain_tx::rules::Rules>,
) -> Option<(Option<TxOp>, Vec<TxSigner>)> {
    use chain_tx::binding_release::{self as release, Action};

    // Several new revisions share their code with earlier wire forms.
    // Admit the exact pair before exposing the bounded summary. The
    // review view carries the full body, including any authorizations.
    if let Some(rules) = active.filter(|r| chain_tx::actions::active(r)) {
        let revisions = || chain_tx::beyond::VERSIONS.iter().chain(chain_tx::actions::HIGH_FILLS);
        if chain_tx::beyond::DIRECT.contains(&code) || revisions().any(|&(c, _)| c == code) {
            let tx = SignedTx::decode_admitted(item, rules).ok()?;
            if chain_tx::beyond::DIRECT.contains(&code) || revisions().any(|&pair| pair == (code, tx.op_version)) {
                let a = chain_tx::envelope::admit(item, rules).ok()?;
                if a.tx_id != *tx_id || tx.op_type != code {
                    return None;
                }
                let reg = tx.action_registry(rules)?;
                let data = crate::send::draft_data(&tx, rules)?;
                let mut fields = serde_json::Map::new();
                for k in [
                    "workId",
                    "classIndex",
                    "accountIndex",
                    "serial",
                    "quantity",
                    "party",
                    "role",
                    "mode",
                    "orderId",
                    "minHigh",
                    "decisionId",
                    "actHash",
                ] {
                    if let Some(v) = data["message"]["body"].get(k).filter(|v| v.is_string() || v.is_number()) {
                        fields.insert(k.into(), v.clone());
                    }
                }
                fields.insert("detailsOmitted".into(), true.into());
                let op = TxOp { kind: reg.op(code)?.name.to_ascii_lowercase(), fields };
                return Some((Some(op), signers_of(&tx)));
            }
        }
    }

    // These five bodies changed at version two. Read only the checked
    // version under the block's own rules. Do not send old
    // authorizations, metadata or schedules in a transaction summary.
    if matches!(code, 0x0b08 | 0x1405 | 0x1411 | 0x1440 | 0x1441) {
        if let Some(rules) = active.filter(|r| {
            #[cfg(feature = "test-clock")]
            if r.network_id == chain_tx::actions::NET && r.joint_19() {
                return true;
            }
            chain_tx::actions::active(r)
        }) {
            let tx = SignedTx::decode_admitted(item, rules).ok()?;
            if tx.op_version == 2 {
                if tx.op_type != code || tx.tx_id().ok()? != *tx_id {
                    return None;
                }
                let reg = crate::send::registry_for(&tx, rules)?;
                chain_tx::envelope::wallet_form_draft(rules, code, 2, &tx.body)?.check(&tx.header, rules).ok()?;
                let data = crate::send::draft_data(&tx, rules)?;
                let keep: &[&str] = match code {
                    0x0b08 => &["lockId", "assetId", "phase", "quantity", "destination"],
                    0x1405 => &["conservationTier", "delayDays", "walletPool"],
                    0x1411 => &["workId", "role", "variation", "supplyRule", "cap"],
                    0x1440 => &["workId", "classIndex", "serial", "quantity", "right", "mode", "endMs"],
                    0x1441 => &["workId", "classIndex", "serial", "holder"],
                    _ => return None,
                };
                let mut fields = serde_json::Map::new();
                for &key in keep {
                    fields.insert(key.into(), data["message"]["body"].get(key)?.clone());
                }
                fields.insert("detailsOmitted".into(), true.into());
                let op = TxOp { kind: reg.op(code)?.name.to_ascii_lowercase(), fields };
                return Some((Some(op), signers_of(&tx)));
            }
        }
    }

    if chain_tx::actions::DIRECT.contains(&code) {
        if let Some(rules) = active.filter(|r| chain_tx::actions::active(r) || crate::send::prior_mirror(code, 1, r)) {
            let a = chain_tx::envelope::admit(item, rules).ok()?;
            if a.tx_id != *tx_id || (a.tx.op_type, a.tx.op_version) != (code, 1) {
                return None;
            }
            let row = chain_tx::devnet::row(code)?;
            let data = crate::send::draft_data(&a.tx, rules)?;
            let mut fields = data["message"]["body"].as_object()?.clone();
            // Keep large uploads, receipts, proof bytes and the sealed salt
            // out of the summary. The full wallet view still signs them.
            let omit: &[&str] = match code {
                0x0b19 => &["signedLeaf", "inclusion"],
                0x1015 => &["requestCid"],
                0x1030 => &["receipt", "receiptSig"],
                0x1031 | 0x1032 => &["items"],
                0x1034 => &["objectA", "sigA", "objectB", "sigB"],
                0x1037 => &["publicDirCid"],
                0x1429 => &["salt"],
                _ => &[],
            };
            for name in omit {
                fields.remove(*name)?;
            }
            if !omit.is_empty() {
                fields.insert("detailsOmitted".into(), true.into());
            }
            let op = TxOp { kind: row.name.to_ascii_lowercase(), fields };
            return Some((Some(op), signers_of(&a.tx)));
        }
    }

    // Indexing checks the block's exact schema and the recorded body,
    // without treating a signature or a record as proof of execution.
    if matches!(code, 0x1020 | 0x1103 | 0x110d | 0x1112..=0x1114) {
        let rules = active.filter(|r| r.joint_19())?;
        let tx = SignedTx::decode_admitted(item, rules).ok()?;
        if tx.network_id != rules.network_id
            || tx.header.rule_version != rules.version
            || tx.op_type != code
            || !rules.accepts_op(code, tx.op_version)
            || tx.tx_id().ok()? != *tx_id
        {
            return None;
        }
        let op = if code == chain_tx::champion_anchor::CODE {
            if tx.op_version != 1 {
                return None;
            }
            let post = chain_tx::champion_anchor::parse(&tx.body, &tx.header, rules).ok()?;
            let fields = json!({
                "namespace": 3, "window": post.minute, "mode": 2, "root": h32(&post.root),
                "leafCount": post.count, "detailsOmitted": true,
            });
            TxOp { kind: "anchor_post".into(), fields: fields.as_object()?.clone() }
        } else {
            chain_tx::envelope::champion_draft(rules, code, tx.op_version, &tx.body)?.check(&tx.header, rules).ok()?;
            let mut op = op_of_in(&tx, tx_id, Some(rules))?;
            let omit: &[&str] = match (code, tx.op_version) {
                (0x1103, 3) => &["aggregate", "decision", "serviceVerdicts"],
                (0x1103, 4) => &["aggregate", "serviceVerdicts"],
                (0x110d, 2) => &["action"],
                (0x1112, 3) => &["approval"],
                (0x1113, 1 | 2) => &[],
                (0x1114, 1) => &["evidence"],
                _ => return None,
            };
            for name in omit {
                op.fields.remove(*name)?;
            }
            if !omit.is_empty() {
                op.fields.insert("detailsOmitted".into(), true.into());
            }
            op
        };
        return Some((Some(op), signers_of(&tx)));
    }
    // A 1415/1 cancellation keeps its original reader, including on old rows.
    // Never infer 1415/2, 1446/1 or 0702/1 from the signed header alone.
    if matches!(code, release::OPEN | release::CANCEL | chain_tx::mixed::MIXED_REQUEST) {
        if code == release::CANCEL && SignedTx::decode(item).is_ok_and(|tx| (tx.op_type, tx.op_version) == (code, 1)) {
            return read(item, tx_id);
        }
        let rules = active.filter(|r| r.joint_19())?;
        let tx = SignedTx::decode_admitted(item, rules).ok()?;
        if tx.network_id != rules.network_id
            || tx.header.rule_version != rules.version
            || tx.op_type != code
            || !rules.accepts_op(code, tx.op_version)
            || tx.tx_id().ok()? != *tx_id
        {
            return None;
        }
        let (kind, fields) = if release::FORMS.contains(&(code, tx.op_version)) {
            match release::check(code, &tx.body, &tx.header, rules).ok()? {
                Action::Release { work, class, step, change, value } => (
                    "bind_release",
                    json!({"workId": h32(&work), "classIndex": class, "step": step, "move": change,
                           "value": value.to_string()}),
                ),
                Action::Cancel { work, class, origin } => (
                    "power_cancel",
                    json!({"workId": h32(&work), "classIndex": class, "slot": release::SLOT,
                           "releaseTxId": h32(&origin)}),
                ),
            }
        } else if (code, tx.op_version) == (chain_tx::mixed::MIXED_REQUEST, chain_tx::mixed::VERSION) {
            let Op::MixedRequest(request) = Op::from_value(code, &tx.body)? else { return None };
            request.check(&tx.header, rules).ok()?;
            let operations: Vec<_> = request.entries.iter().map(Op::code).collect();
            ("mixed_request", json!({"count": operations.len(), "opTypes": operations, "detailsOmitted": true}))
        } else {
            return None;
        };
        let op = TxOp { kind: kind.into(), fields: fields.as_object()?.clone() };
        return Some((Some(op), signers_of(&tx)));
    }
    if !matches!(
        code,
        0x0906..=0x0908 | 0x0b06..=0x0b08 | 0x0b10..=0x0b18 |
        0x1006..=0x1008 | 0x1011 | 0x1016 | 0x1018..=0x101a |
        0x1404 | 0x1412 | 0x1414 | 0x1416 | 0x1417 | 0x1434 | 0x1440..=0x1443 |
        0x1106..=0x1108 | 0x110a..=0x110c | 0x1110 | 0x1427 | 0x1431..=0x1433 | 0x1437..=0x143e | 0x144b..=0x144e
    ) {
        if chain_tx::network::OPS.iter().any(|&(op, _)| op == code) || matches!(code, 0x0126 | 0x0127 | 0x0509) {
            // A pre-upgrade proposal can execute under a later minimum.
            // Keep the ordinary decoder first, including its identity checks.
            if let Ok(old) = SignedTx::decode(item) {
                if old.op_type != code || old.tx_id().ok()? != *tx_id {
                    return None;
                }
                return Some((op_of(&old, tx_id), signers_of(&old)));
            }
            if let Some(r) = active.filter(|r| r.joint_19()) {
                let tx = SignedTx::decode_admitted(item, r).ok()?;
                if chain_tx::network::OPS.contains(&(code, tx.op_version))
                    || (tx.op_version == 1 && matches!(code, 0x0126 | 0x0127 | 0x0509))
                {
                    if !r.accepts_op(code, tx.op_version)
                        || tx.network_id != r.network_id
                        || tx.header.rule_version != r.version
                        || tx.op_type != code
                        || tx.tx_id().ok()? != *tx_id
                    {
                        return None;
                    }
                    return Some((op_of_in(&tx, tx_id, Some(r)), signers_of(&tx)));
                }
            }
        }
        return read(item, tx_id);
    }
    let version = if code == 0x1107 { 2 } else { 1 };
    let rules = active.filter(|r| r.joint_19() || crate::send::ticket_payment(r, code, version))?;
    if matches!(code, 0x1106 | 0x1107 | 0x1110) && !rules.accepts_op(code, version) {
        return None;
    }
    let tx = SignedTx::decode_admitted(item, rules).ok()?;
    if tx.network_id != rules.network_id
        || tx.header.rule_version != rules.version
        || (tx.op_type, tx.op_version) != (code, version)
        || tx.tx_id().ok()? != *tx_id
    {
        return None;
    }
    let mut op = op_of_in(&tx, tx_id, Some(rules))?;
    // The receipt does not need claim secrets, proofs or uploaded data.
    let omit: &[&str] = match code {
        0x0b07 => &["preimage"],
        0x0b13 => &["proof", "evidence"],
        0x0b14 => &["items"],
        0x0b15 => &["evidence"],
        0x1427 => &["resale"],
        0x1432 => &["states", "transitions"],
        0x1433 => &["deps"],
        0x1437 => &["cid"],
        0x143a => &["data"],
        0x144b => &["serials"],
        0x144c => &["slots"],
        0x144d => &["inputs", "outputs", "basisBps"],
        0x144e => &["cites"],
        0x1434 => &["chunk", "proof"],
        _ => &[],
    };
    for name in omit {
        op.fields.remove(*name)?;
    }
    if !omit.is_empty() {
        op.fields.insert("detailsOmitted".into(), true.into());
    }
    Some((Some(op), signers_of(&tx)))
}
