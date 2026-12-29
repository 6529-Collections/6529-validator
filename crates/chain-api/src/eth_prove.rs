//! The prove route's work (`node_api::chain::eth_prove` gives its shape):
//! from the node's own Ethereum source, the drafts that put an account,
//! its slots or a receipt's log at a finalized Ethereum block on the 6529
//! chain (P61 "Reading Ethereum by proof", rule version 13).
//!
//! 1. The rule set at the head's next slot must run 0x0D01 and 0x0D02.
//! 2. The block: `"head"` is the chain's newest committed head; a number is
//!    held when the chain has its EthHeader, else reached from the nearest
//!    held header above it: by CHILD when it is at most
//!    [`ETH_PROVE_CHILD_FIRST`] blocks away, else by HISTORY with it as the
//!    anchor (EIP-2935, within 8,191 blocks), or by CHILD again, at most
//!    [`ProveLimits::child_steps`] away, where the history contract doesn't
//!    exist at the anchor.
//! 3. The source gives the data (`DataSource::eth_proof_inputs`), and it is
//!    checked here again: the header's hash is the held one's, or each
//!    header of the CHILD chain is its child's parent down from the held
//!    one, or the history contract's slot at the anchor holds the header's
//!    hash; the planner walks every proof from the header's roots
//!    (`chain_tx::eth_steps`, the chain's own verifier and part parser);
//!    an account's code hashes to its codeHash.
//! 4. Each step is drafted for the signer on the next nonce, as API mode's
//!    `/v1/draft` drafts it (`build_draft_with`).
//!
//! Nothing is signed or kept, and the chain checks every step again when
//! it runs. API mode's `POST /v1/eth/prove` ([`api_mode_answer`]) counts
//! each request against its client's rate first ([`RateCounts`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use chain_exec::eth::facts;
use chain_exec::eth::proof::{HISTORY_CONTRACT, HISTORY_WINDOW};
use chain_tx::eth_proof::{self as ep, trie, HeaderFields, Walk};
use chain_tx::eth_steps::{self as es, PlanError};
use chain_tx::hash::{keccak256, B32};
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Ty};
use node_api::chain::{
    eth_state_oldest, Amount, EthBlockRef, EthProve, EthProveAccount, EthProveBlock, EthProveEvent, EthProveHeld,
    EthProveRecord, EthProveRequest, EthProveSlot, EthProveStep, EthProveWhat, EthReach, EthReachVia, IdAnswer,
    ETH_PROVE_API_PER_DAY, ETH_PROVE_API_PER_MINUTE, ETH_PROVE_API_READS_PER_MINUTE, ETH_PROVE_CHILD_FIRST,
    ETH_PROVE_CHILD_MAX, ETH_PROVE_CODE_MAX, ETH_PROVE_HELD_FOR_MS, ETH_PROVE_HISTORY_WINDOW, ETH_PROVE_SLOTS_MAX,
    ETH_STATE_KEEP_BLOCKS, ETH_STATE_NOT_HELD_WORDS,
};
use node_api::config::ChainEthProveSection;
use node_api::hex::{h, h32};
use node_api::ports::{EthFinalizedFn, EthProofAsk, EthProofInputs, EthSlotAt, EthWindowFn, ProofWindow, ReadBudget};
use node_api::PortError;
use serde_json::{json, Map, Value as J};

use crate::api_mode::draft::build_draft_with;
use crate::api_mode::http::Request;
use crate::api_mode::json::to_json;
use crate::api_mode::reads::ApiError;
use crate::api_mode::{Hub, Views};

/// keccak256 of empty code: an account with no code.
const EMPTY_CODE_HASH: B32 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// What a node lets one request ask: its config, these by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProveLimits {
    /// The most storage slots one request proves.
    pub slots: usize,
    /// The most CHILD steps a reach takes.
    pub child_steps: u64,
    /// The blocks below the source's finalized block at which it keeps
    /// state (`[ethereum] state_keep_blocks`): the answer's
    /// `block.state_oldest`.
    pub state_keep_blocks: u64,
    /// For a request from outside this node (API mode), the source's
    /// finalized block now: the block must be at most
    /// [`ETH_PROVE_HISTORY_WINDOW`] below it, and an account's at most
    /// `state_keep_blocks`, refused before any server is asked. `None` for
    /// the holder's own page, which the source's own limits bound.
    pub outside_finalized: Option<u64>,
}

impl Default for ProveLimits {
    fn default() -> ProveLimits {
        ProveLimits {
            slots: ETH_PROVE_SLOTS_MAX,
            child_steps: ETH_PROVE_CHILD_MAX,
            state_keep_blocks: ETH_STATE_KEEP_BLOCKS,
            outside_finalized: None,
        }
    }
}

/// A node's prove settings (`[chain.eth_prove]`): what one request may
/// ask, and API mode's requests per client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProveSettings {
    pub limits: ProveLimits,
    /// API mode's requests per client a minute; 0 refuses every one.
    pub per_minute: u32,
    /// API mode's requests per client a UTC day; 0 refuses every one.
    pub per_day: u32,
    /// API mode's reads of the node's Ethereum servers a minute, every
    /// client together ([`ReadBudget`]).
    pub reads_per_minute: u32,
}

impl Default for ProveSettings {
    fn default() -> ProveSettings {
        ProveSettings {
            limits: ProveLimits::default(),
            per_minute: ETH_PROVE_API_PER_MINUTE,
            per_day: ETH_PROVE_API_PER_DAY,
            reads_per_minute: ETH_PROVE_API_READS_PER_MINUTE,
        }
    }
}

impl ProveSettings {
    /// The settings `[chain.eth_prove]` gives, each absent value its
    /// default, with `[ethereum] state_keep_blocks`.
    pub fn of(section: Option<&ChainEthProveSection>, state_keep_blocks: u64) -> ProveSettings {
        let mut d = ProveSettings::default();
        d.limits.state_keep_blocks = state_keep_blocks;
        let Some(s) = section else { return d };
        ProveSettings {
            limits: ProveLimits {
                slots: s.slots_max.unwrap_or(d.limits.slots),
                child_steps: s.child_steps_max.unwrap_or(d.limits.child_steps),
                state_keep_blocks,
                outside_finalized: None,
            },
            per_minute: s.api_per_minute.unwrap_or(d.per_minute),
            per_day: s.api_per_day.unwrap_or(d.per_day),
            reads_per_minute: s.api_reads_per_minute.unwrap_or(d.reads_per_minute),
        }
    }
}

/// The node's Ethereum source's reads for a request.
pub type ProofsFn<'a> = &'a dyn Fn(&EthProofAsk) -> Result<EthProofInputs, PortError>;

/// What the prove routes read when a request comes: the node's Ethereum
/// source's proofs and its finalized block, and the node's settings.
#[derive(Clone)]
pub struct ProveHandles {
    /// The source's proofs.
    pub proofs: EthProofsFn,
    /// The source's finalized block now.
    pub finalized: EthFinalizedFn,
    /// Whether the source's servers prove state at its finalized block.
    pub window: EthWindowFn,
    /// `[chain.eth_prove]` and `[ethereum] state_keep_blocks`.
    pub settings: ProveSettings,
    /// API mode's reads a minute ([`ProveSettings::reads_per_minute`]):
    /// one budget for the whole node, which every request from outside it
    /// takes from and the node's own reads never do.
    pub reads: ReadBudget,
}

/// The prove routes' handles as the node holds them when a request comes:
/// `None` before it has a source.
pub type ProveSource = Arc<dyn Fn() -> Option<ProveHandles> + Send + Sync>;

/// 429 `busy`: the node's reads for others this minute are used.
fn busy(secs: u64) -> ApiError {
    ApiError::new(
        429,
        "busy",
        format!("this node's reads of Ethereum's servers for others are used for this minute; try again in {secs} s"),
    )
    .with_retry_after(secs)
}

fn unprocessable(message: impl Into<String>) -> ApiError {
    ApiError::new(422, "bad_request", message)
}

fn next_draft_nonce(nonce: u64) -> Result<u64, ApiError> {
    nonce.checked_add(1).ok_or_else(|| unprocessable("the draft nonce must be less than 2^64 - 1"))
}

fn disagrees(message: impl Into<String>) -> ApiError {
    ApiError::new(502, "source_disagrees", message)
}

/// The source's refusals: a block above its finalized one (409
/// `not_final`), a transaction it doesn't know (422 `bad_request`); and
/// anything else, 503 `source_unavailable`.
fn port(e: PortError) -> ApiError {
    match e {
        PortError::Refused(m) => {
            if let Some(rest) = m.strip_prefix("not_final: ") {
                ApiError::new(409, "not_final", rest.to_string())
            } else if let Some(rest) = m.strip_prefix("state_not_held: ") {
                ApiError::new(409, "state_not_held", format!("{ETH_STATE_NOT_HELD_WORDS} ({rest})"))
            } else if let Some(rest) = m.strip_prefix("not_reachable: ") {
                ApiError::new(409, "not_reachable", rest.to_string())
            } else if let Some(secs) = m.strip_prefix("busy: ").and_then(|s| s.parse::<u64>().ok()) {
                busy(secs)
            } else {
                unprocessable(m)
            }
        }
        PortError::Unavailable(m) => ApiError::new(503, "source_unavailable", m),
        other => ApiError::new(503, "source_unavailable", other.to_string()),
    }
}

fn hex_bytes(s: &str, len: usize, what: &str) -> Result<Vec<u8>, ApiError> {
    let t = s.strip_prefix("0x").ok_or_else(|| unprocessable(format!("{what}: 0x and {} hex digits", 2 * len)))?;
    if t.len() != 2 * len || !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(unprocessable(format!("{what}: 0x and {} hex digits", 2 * len)));
    }
    Ok((0..len).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap_or(0)).collect())
}

fn word(s: &str, what: &str) -> Result<B32, ApiError> {
    Ok(hex_bytes(s, 32, what)?.try_into().unwrap_or([0; 32]))
}

fn address(s: &str, what: &str) -> Result<[u8; 20], ApiError> {
    Ok(hex_bytes(s, 20, what)?.try_into().unwrap_or([0; 20]))
}

/// A header's fields, by the chain's own shape check (0x0D01's step 6)
/// with the item counts `rules` takes.
fn header_fields(rlp: &[u8], rules: &Rules) -> Option<HeaderFields> {
    ep::header_fields(rlp, rules.eth_header_items()).ok()
}

/// EIP-2935's slot for block `number`: `number mod 8,191`, a 32-byte word.
pub fn history_slot(number: u64) -> B32 {
    let mut slot = [0u8; 32];
    slot[24..].copy_from_slice(&(number % HISTORY_WINDOW).to_be_bytes());
    slot
}

/// How the steps reach the block's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    Held,
    /// CHILD down from this held header.
    Child(u64),
    /// HISTORY from this held anchor.
    History(u64),
}

fn plan(e: PlanError) -> ApiError {
    match e {
        PlanError::NoSuchLog { log_pos } => unprocessable(format!("the receipt has no log {log_pos}")),
        other => disagrees(format!("the source's proof doesn't make steps the chain takes: {other:?}")),
    }
}

/// One step before its draft: the operation and its body, a sentence, and
/// the records it leaves.
struct Planned {
    op: Op,
    summary: String,
    records: Vec<(&'static str, Vec<u8>)>,
}

fn n_words(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The CHILD steps down from the held header `top` to block `number`: the
/// source's chain checked from the held header's hash down, each header
/// its child's parent.
fn child_plan(
    state: &chain_state::State,
    rules: &Rules,
    number: u64,
    top: u64,
    inputs: &EthProofInputs,
) -> Result<Vec<Planned>, ApiError> {
    let rec = facts::eth_header(state, top)?.ok_or_else(|| disagrees("the held header went"))?;
    let chain = &inputs.chain;
    if chain.len() as u64 != top - number + 1 || chain.last() != Some(&inputs.header) {
        return Err(disagrees(format!("the source's headers don't run from block {top} down to {number}")));
    }
    if keccak256(&chain[0]) != rec.hash {
        return Err(disagrees(format!("block {top}'s header doesn't hash to the one the chain holds")));
    }
    for w in chain.windows(2) {
        let child = header_fields(&w[0], rules).ok_or_else(|| disagrees("a header doesn't decode"))?;
        if child.parent_hash != keccak256(&w[1]) {
            return Err(disagrees(format!("block {}'s parent isn't the source's header", child.number)));
        }
    }
    let steps = es::child_steps(chain, rules).map_err(plan)?;
    let mut out = Vec::new();
    for (s, w) in steps.into_iter().zip(chain.windows(2)) {
        let f = header_fields(&w[1], rules).ok_or_else(|| disagrees("a header doesn't decode"))?;
        out.push(Planned {
            summary: format!(
                "Records Ethereum block {}'s header, the parent of block {}, which the chain holds",
                n_words(f.number),
                n_words(f.number + 1)
            ),
            records: vec![("EthHeader", chain_state::keys::eth_header(f.number))],
            op: Op::ExternalCheckpointSubmit(s),
        });
    }
    Ok(out)
}

/// The HISTORY steps from the held anchor `a` to block `number`: EIP-2935's
/// history contract's account and its slot for the block at `a` (unless the
/// chain holds the slot), checked to hold the header's hash, then the
/// header. `None` when the history contract doesn't exist at `a`.
fn history_plan(
    state: &chain_state::State,
    rules: &Rules,
    number: u64,
    a: u64,
    header: &[u8],
    hash: &B32,
    inputs: &EthProofInputs,
) -> Result<Option<Vec<Planned>>, ApiError> {
    let slot = history_slot(number);
    let mut out = Vec::new();
    let other = || disagrees(format!("the history contract at block {a} holds another hash for block {number}"));
    match facts::eth_slot(state, a, &HISTORY_CONTRACT, &slot)? {
        Some(word) if word != *hash => return Err(other()),
        Some(_) => {}
        None => {
            let anchor = facts::eth_header(state, a)?.ok_or_else(|| disagrees("the held anchor went"))?;
            let (steps, walk) =
                es::account_steps(a, &HISTORY_CONTRACT, &anchor.state_root, &inputs.history_account, rules)
                    .map_err(plan)?;
            let acct = match walk {
                Walk::Present(v) => {
                    ep::value_state(&v).map_err(|_| disagrees("the history contract's value doesn't decode"))?
                }
                Walk::Absent { .. } => return Ok(None),
                Walk::Continue { .. } => return Err(disagrees("the history contract's proof ends before its leaf")),
            };
            let n = steps.len();
            for (k, s) in steps.into_iter().enumerate() {
                out.push(Planned {
                    summary: format!(
                        "Proves EIP-2935's history contract at Ethereum block {}: step {} of {n}",
                        n_words(a),
                        k + 1
                    ),
                    records: if k + 1 == n {
                        vec![("EthAccount", chain_state::keys::eth_account(a, &HISTORY_CONTRACT))]
                    } else {
                        vec![]
                    },
                    op: Op::ExternalInputSubmit(s),
                });
            }
            let (steps, walk) =
                es::slot_steps(a, &HISTORY_CONTRACT, &acct.storage_root, &slot, &inputs.history_slot, rules)
                    .map_err(plan)?;
            let word = match walk {
                Walk::Present(v) => ep::value_storage(&v).map_err(|_| disagrees("the history slot doesn't decode"))?,
                Walk::Absent { .. } => [0; 32],
                Walk::Continue { .. } => return Err(disagrees("the history slot's proof ends before its leaf")),
            };
            if word != *hash {
                return Err(other());
            }
            let n = steps.len();
            for (k, s) in steps.into_iter().enumerate() {
                out.push(Planned {
                    summary: format!(
                        "Proves the history contract's slot for block {} at Ethereum block {}: step {} of {n}",
                        n_words(number),
                        n_words(a),
                        k + 1
                    ),
                    records: if k + 1 == n {
                        vec![("EthSlot", chain_state::keys::eth_slot(a, &HISTORY_CONTRACT, &slot))]
                    } else {
                        vec![]
                    },
                    op: Op::ExternalInputSubmit(s),
                });
            }
        }
    }
    let s = es::history_step(header.to_vec(), a, rules).map_err(plan)?;
    out.push(Planned {
        summary: format!(
            "Records Ethereum block {}'s header from the history contract at block {}, which the chain holds",
            n_words(number),
            n_words(a)
        ),
        records: vec![("EthHeader", chain_state::keys::eth_header(number))],
        op: Op::ExternalCheckpointSubmit(s),
    });
    Ok(Some(out))
}

/// The route: `req` over `views`' head at `base_fees`, reading the node's
/// Ethereum source through `proofs`, under `limits`.
pub fn prove(
    views: &Views,
    base_fees: Option<&[(u8, u128)]>,
    req: &EthProveRequest,
    proofs: ProofsFn<'_>,
    limits: ProveLimits,
) -> Result<EthProve, ApiError> {
    let head = &views.head;
    let state = &head.state;
    let rules = views
        .schedule
        .rules_at(head.at.slot.saturating_add(1))
        .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    if !rules.eth_input() {
        return Err(ApiError::new(
            422,
            "not_admitted",
            format!("rule version {} doesn't run reading Ethereum by proof (0x0D01, 0x0D02)", rules.version),
        ));
    }
    // What to prove.
    let mut ask = EthProofAsk::default();
    let mut tx_hash = None;
    let (account, slots) = match &req.prove {
        EthProveWhat::Account { account, slots } => {
            let a = address(account, "account")?;
            let s = slots.as_deref().unwrap_or(&[]);
            if s.len() > limits.slots {
                return Err(unprocessable(format!("{} slots: at most {}", s.len(), limits.slots)));
            }
            let s = s.iter().map(|x| word(x, "slot")).collect::<Result<Vec<_>, _>>()?;
            ask.account = Some(a);
            ask.slots = s.clone();
            ask.code = true;
            (Some(a), s)
        }
        EthProveWhat::Log { tx, .. } => {
            tx_hash = Some(word(tx, "tx")?);
            ask.tx = tx_hash;
            (None, Vec::new())
        }
    };
    // The block and how the chain reaches it.
    let committed = facts::eth_head(state)?;
    let number = match req.block {
        EthBlockRef::Head => committed.map(|h| h.number).ok_or_else(|| {
            ApiError::new(409, "not_reachable", "the chain holds no Ethereum head yet: its input hasn't opened")
        })?,
        EthBlockRef::Number(n) => n,
    };
    // From outside this node, only what its source serves from its own
    // window, refused before any server is asked: a header within
    // EIP-2935's window below the finalized block, an account's state
    // within the blocks its servers keep.
    if let Some(finalized) = limits.outside_finalized {
        let oldest = finalized.saturating_sub(ETH_PROVE_HISTORY_WINDOW);
        if number < oldest {
            return Err(ApiError::new(
                409,
                "not_reachable",
                format!(
                    "block {} is more than {} blocks below Ethereum's finalized block {}: this node proves blocks \
                     from {} up for others",
                    n_words(number),
                    n_words(ETH_PROVE_HISTORY_WINDOW),
                    n_words(finalized),
                    n_words(oldest)
                ),
            ));
        }
        let state_oldest = eth_state_oldest(finalized, limits.state_keep_blocks);
        if account.is_some() && number < state_oldest {
            return Err(ApiError::new(
                409,
                "state_not_held",
                format!("{ETH_STATE_NOT_HELD_WORDS} (block {number}; the oldest is {state_oldest})"),
            ));
        }
    }
    let held = facts::eth_header(state, number)?;
    let mut reach = match &held {
        Some(_) => Reach::Held,
        None => {
            // Nothing above the chain's newest head is held: a newer block
            // can't be reached yet.
            let newest = committed.map_or(0, |h| h.number);
            if number >= newest {
                return Err(ApiError::new(
                    409,
                    "not_reachable",
                    format!(
                        "block {} isn't below the chain's newest Ethereum head (block {}): ask again once a newer head commits",
                        n_words(number),
                        n_words(newest)
                    ),
                ));
            }
            // The nearest held header above the block, within EIP-2935's
            // window.
            let last = number.saturating_add(HISTORY_WINDOW).min(newest);
            let mut top = None;
            for m in number + 1..=last {
                if facts::eth_header(state, m)?.is_some() {
                    top = Some(m);
                    break;
                }
            }
            let top = top.ok_or_else(|| {
                let newest = committed.map_or("none yet".to_string(), |h| format!("block {}", n_words(h.number)));
                ApiError::new(
                    409,
                    "not_reachable",
                    format!(
                        "the chain holds no Ethereum header from block {} to {} to reach block {} from (its newest \
                         head: {newest})",
                        n_words(number + 1),
                        n_words(last),
                        n_words(number)
                    ),
                )
            })?;
            let slot_held = facts::eth_slot(state, top, &HISTORY_CONTRACT, &history_slot(number))?.is_some();
            if top - number <= ETH_PROVE_CHILD_FIRST.min(limits.child_steps) && !slot_held {
                Reach::Child(top)
            } else {
                Reach::History(top)
            }
        }
    };
    ask.number = Some(number);
    let fetch = |ask: &mut EthProofAsk, reach: Reach| -> Result<(EthProofInputs, HeaderFields, B32), ApiError> {
        ask.headers_from = match reach {
            Reach::Child(top) => Some(top),
            _ => None,
        };
        ask.history = match reach {
            Reach::History(a) => Some(EthSlotAt { number: a, account: HISTORY_CONTRACT, slot: history_slot(number) }),
            _ => None,
        };
        let inputs = proofs(ask).map_err(port)?;
        if inputs.number != number {
            return Err(unprocessable(format!(
                "the transaction is in block {}, not {}",
                n_words(inputs.number),
                n_words(number)
            )));
        }
        let hf = header_fields(&inputs.header, rules).ok_or_else(|| disagrees("the source's header doesn't decode"))?;
        if hf.number != number {
            return Err(disagrees(format!("the source gave block {}'s header for {number}", hf.number)));
        }
        let hash = keccak256(&inputs.header);
        Ok((inputs, hf, hash))
    };
    let (mut inputs, mut hf, mut hash) = fetch(&mut ask, reach)?;
    let mut planned: Vec<Planned> = Vec::new();
    match reach {
        Reach::Held => {
            if held.as_ref().map(|r| r.hash) != Some(hash) {
                return Err(disagrees(format!("block {number}'s header doesn't hash to the one the chain holds")));
            }
        }
        Reach::Child(top) => planned.extend(child_plan(state, rules, number, top, &inputs)?),
        Reach::History(a) => match history_plan(state, rules, number, a, &inputs.header, &hash, &inputs)? {
            Some(p) => planned.extend(p),
            None => {
                // The history contract doesn't exist at the anchor: CHILD
                // from it, within the limit.
                if a - number > limits.child_steps {
                    return Err(ApiError::new(
                        409,
                        "not_reachable",
                        format!(
                            "EIP-2935's history contract doesn't exist at block {}, the nearest header the chain \
                             holds above block {}, and it is more than {} blocks above",
                            n_words(a),
                            n_words(number),
                            limits.child_steps
                        ),
                    ));
                }
                reach = Reach::Child(a);
                (inputs, hf, hash) = fetch(&mut ask, reach)?;
                planned.extend(child_plan(state, rules, number, a, &inputs)?);
            }
        },
    }
    // The facts the chain already holds with more than an hour left: listed
    // in `held`, not proved again. The proofs are still walked, for the
    // answer's values and the slots' storage root.
    let reach_steps = planned.len();
    let soon = views.made_ms.saturating_add(ETH_PROVE_HELD_FOR_MS);
    let mut held_facts = Vec::new();
    let mut hold = |family: &str, key: Vec<u8>, expires: Option<u64>| match expires {
        Some(e) if e > soon => {
            held_facts.push(EthProveHeld { family: family.into(), key: h(&key), expires_ms: e });
            true
        }
        _ => false,
    };
    let mut account_out = None;
    let mut slots_out = None;
    let mut event = None;
    if let Some(a) = account {
        let (steps, walk) =
            es::account_steps(number, &a, &hf.state_root, &inputs.account_proof, rules).map_err(plan)?;
        let acct_exp = facts::eth_account(state, number, &a)?.map(|r| r.expires_ms);
        let steps =
            if hold("EthAccount", chain_state::keys::eth_account(number, &a), acct_exp) { vec![] } else { steps };
        let n = steps.len();
        for (k, s) in steps.into_iter().enumerate() {
            let last = k + 1 == n;
            planned.push(Planned {
                summary: format!(
                    "Proves account {} at Ethereum block {}: step {} of {n} from the block's state root",
                    h(&a),
                    n_words(number),
                    k + 1
                ),
                records: if last { vec![("EthAccount", chain_state::keys::eth_account(number, &a))] } else { vec![] },
                op: Op::ExternalInputSubmit(s),
            });
        }
        let acct = match walk {
            Walk::Present(v) => Some(ep::value_state(&v).map_err(|_| disagrees("the account's value doesn't decode"))?),
            Walk::Absent { .. } => None,
            Walk::Continue { .. } => return Err(disagrees("the account's proof ends before its leaf")),
        };
        let code_hash = acct.map_or(EMPTY_CODE_HASH, |x| x.code_hash);
        let code = match (&inputs.code, code_hash == EMPTY_CODE_HASH) {
            (_, true) => None,
            (Some(c), false) => {
                if c.len() > ETH_PROVE_CODE_MAX {
                    return Err(ApiError::new(
                        422,
                        "code_too_large",
                        format!("the account's code is {} bytes, past {}", c.len(), ETH_PROVE_CODE_MAX),
                    ));
                }
                if keccak256(c) != code_hash {
                    return Err(disagrees("the account's code doesn't hash to its codeHash"));
                }
                Some(h(c))
            }
            (None, false) => return Err(disagrees("the source gave no code for an account with code")),
        };
        account_out = Some(EthProveAccount {
            address: h(&a),
            exists: acct.is_some(),
            nonce: acct.map_or(0, |x| x.nonce),
            balance: u256_decimal(&acct.map_or([0; 32], |x| x.balance)),
            code_hash: h32(&code_hash),
            code,
        });
        if !slots.is_empty() {
            let storage_root = acct.map(|x| x.storage_root).ok_or_else(|| {
                unprocessable(format!("account {} doesn't exist at block {number}: it has no slots", h(&a)))
            })?;
            if inputs.storage_proofs.len() != slots.len() {
                return Err(disagrees("the source gave another number of slot proofs"));
            }
            let mut values = Vec::new();
            for (slot, nodes) in slots.iter().zip(&inputs.storage_proofs) {
                let (steps, walk) = es::slot_steps(number, &a, &storage_root, slot, nodes, rules).map_err(plan)?;
                let key = chain_state::keys::eth_slot(number, &a, slot);
                let exp = match facts::eth_slot(state, number, &a, slot)? {
                    Some(_) => Some(chain_exec::typed::get::<chain_exec::typed::EthSlot, _>(state, &key)?.expires_ms),
                    None => None,
                };
                let steps = if hold("EthSlot", key, exp) { vec![] } else { steps };
                let n = steps.len();
                for (k, s) in steps.into_iter().enumerate() {
                    let last = k + 1 == n;
                    planned.push(Planned {
                        summary: format!(
                            "Proves slot {} of account {} at Ethereum block {}: step {} of {n}",
                            h32(slot),
                            h(&a),
                            n_words(number),
                            k + 1
                        ),
                        records: if last {
                            vec![("EthSlot", chain_state::keys::eth_slot(number, &a, slot))]
                        } else {
                            vec![]
                        },
                        op: Op::ExternalInputSubmit(s),
                    });
                }
                let value = match walk {
                    Walk::Present(v) => {
                        ep::value_storage(&v).map_err(|_| disagrees("a slot's value doesn't decode"))?
                    }
                    Walk::Absent { .. } => [0; 32],
                    Walk::Continue { .. } => return Err(disagrees("a slot's proof ends before its leaf")),
                };
                values.push(EthProveSlot { slot: h32(slot), value: h32(&value) });
            }
            slots_out = Some(values);
        }
    }
    if let EthProveWhat::Log { log, .. } = &req.prove {
        let r = inputs.receipt.as_ref().ok_or_else(|| disagrees("the source gave no receipt path"))?;
        let (steps, _, log_hash) =
            es::receipt_steps(number, r.tx_index, *log, &hf.receipts_root, &r.nodes, rules).map_err(plan)?;
        // The log itself, from the receipt leaf the steps walked to.
        let lg = r
            .nodes
            .last()
            .and_then(|leaf| receipt_of_leaf(leaf))
            .and_then(|rc| rc.logs.get(usize::from(*log)).cloned())
            .filter(|lg| lg.hash() == log_hash)
            .ok_or_else(|| disagrees("the receipt's leaf doesn't give the log its steps prove"))?;
        event = Some(EthProveEvent {
            tx_hash: tx_hash.map_or_else(String::new, |t| h32(&t)),
            tx_index: r.tx_index,
            log_index: *log,
            address: h(&lg.address),
            topics: lg.topics.iter().map(h32).collect(),
        });
        let exp = facts::eth_log(state, number, r.tx_index, *log)?.map(|l| l.expires_ms);
        let steps =
            if hold("EthLog", chain_state::keys::eth_log(number, r.tx_index, *log), exp) { vec![] } else { steps };
        let n = steps.len();
        for (k, s) in steps.into_iter().enumerate() {
            let last = k + 1 == n;
            let what = if s.trie == trie::RECEIPTS { "the walk to its receipt" } else { "a part of its receipt" };
            planned.push(Planned {
                summary: format!(
                    "Proves log {log} of transaction {} at Ethereum block {}: {what}, step {} of {n}",
                    r.tx_index,
                    n_words(number),
                    k + 1
                ),
                records: if last {
                    vec![("EthLog", chain_state::keys::eth_log(number, r.tx_index, *log))]
                } else {
                    vec![]
                },
                op: Op::ExternalInputSubmit(s),
            });
        }
    }
    // Every asked fact held: nothing to prove, so no reach either.
    if planned.len() == reach_steps {
        planned.clear();
    }
    // The drafts, each on the next nonce.
    let mut steps = Vec::new();
    let mut records = Vec::new();
    let mut fee_total: u128 = 0;
    let mut valid_until = u64::MAX;
    let mut nonce = req.nonce;
    for (i, p) in planned.into_iter().enumerate() {
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let (op_type, name) = match &p.op {
            Op::ExternalCheckpointSubmit(_) => (code::EXTERNAL_CHECKPOINT_SUBMIT, "EXTERNAL_CHECKPOINT_SUBMIT"),
            _ => (code::EXTERNAL_INPUT_SUBMIT, "EXTERNAL_INPUT_SUBMIT"),
        };
        let body = body_json(op_type, &p.op)?;
        let mut o = Map::new();
        o.insert("opType".into(), json!(op_type));
        o.insert("body".into(), body.clone());
        o.insert("signer".into(), json!(req.signer));
        if let Some(pr) = &req.principal {
            o.insert("principal".into(), json!(pr));
        }
        o.insert("nonceLane".into(), json!(req.nonce_lane));
        if let Some(x) = nonce {
            o.insert("nonce".into(), json!(x.to_string()));
        }
        let draft = build_draft_with(views, &o, base_fees, None)?;
        let header = &draft["envelope"]["header"];
        let this = header["nonce"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| disagrees("a draft with no nonce"))?;
        nonce = Some(next_draft_nonce(this)?);
        let fee: u128 = draft["fee"]["maxFee"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| disagrees("a draft with no fee"))?;
        let expires: u64 = header["expiresAt"].as_str().and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
        fee_total = fee_total.saturating_add(fee);
        valid_until = valid_until.min(expires);
        for (family, key) in p.records {
            records.push(EthProveRecord { family: family.into(), key: h(&key), after_step: n });
        }
        steps.push(EthProveStep {
            n,
            op: name.into(),
            op_type: format!("0x{op_type:04x}"),
            summary: p.summary,
            body,
            fee: Amount(fee),
            draft,
        });
    }
    Ok(EthProve {
        block: EthProveBlock {
            number,
            hash: h32(&hash),
            timestamp: hf.timestamp,
            held: held.is_some(),
            state_oldest: eth_state_oldest(inputs.finalized, limits.state_keep_blocks),
        },
        reach: match reach {
            Reach::Held => EthReach { via: EthReachVia::Held, from: number },
            Reach::Child(top) => EthReach { via: EthReachVia::Child, from: top },
            Reach::History(a) => EthReach { via: EthReachVia::History, from: a },
        },
        steps,
        fee_total: Amount(fee_total),
        records,
        valid_until: if valid_until == u64::MAX { views.made_ms } else { valid_until },
        nonce_window: rules.nonce_window,
        account: account_out,
        slots: slots_out,
        event,
        held: held_facts,
    })
}

/// The receipt a receipts-trie leaf holds: the leaf node's value, decoded
/// by the chain's own receipt rule.
fn receipt_of_leaf(leaf: &[u8]) -> Option<ep::Receipt> {
    let node = ep::decode(leaf, ep::NODE_LEN_FIELD_MAX).ok()?;
    let value = node.items()?.get(1)?.as_str()?;
    ep::value_receipt(value).ok()
}

/// A body as `/v1/draft` takes it, by field name (`to_json` of the
/// operation's schema value).
fn body_json(op_type: u16, op: &Op) -> Result<J, ApiError> {
    let reg = registry();
    let primary = reg.primary_type(op_type, 1).ok_or_else(|| disagrees("no schema for the operation"))?;
    let name = reg
        .struct_names()
        .find(|n| *n == format!("{primary}Body"))
        .ok_or_else(|| disagrees("no body struct for the operation"))?;
    to_json(reg, &Ty::Struct(name), &op.to_value()).ok_or_else(|| disagrees("the body doesn't encode"))
}

/// A 256-bit big-endian word as a decimal string.
fn u256_decimal(w: &B32) -> String {
    // Long division by 10 over the 32 bytes.
    let mut n = w.to_vec();
    let mut digits = Vec::new();
    while n.iter().any(|b| *b != 0) {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let cur = (rem << 8) | u32::from(*b);
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// The node's Ethereum source's reads, as the node hands them to the
/// routes (`DataSource::eth_proof_inputs`).
pub use node_api::ports::EthProofsFn;

/// The route's answer over `hub`: 200 and an `EthProve`, or API mode's
/// refusal shape (`IdAnswer::error`) with the refusal's status.
pub fn answer(
    hub: &crate::api_mode::Hub,
    proofs: ProofsFn<'_>,
    limits: ProveLimits,
    body: &[u8],
) -> node_api::chain::IdAnswer {
    let run = || -> Result<EthProve, ApiError> {
        let req: EthProveRequest =
            serde_json::from_slice(body).map_err(|e| unprocessable(format!("an EthProveRequest: {e}")))?;
        let views = hub.views().ok_or_else(|| ApiError::unavailable("no chain state yet"))?;
        let base_fees = hub.driver().and_then(|d| (d.read)()).map(|r| r.base_fees.clone());
        prove(&views, base_fees.as_deref(), &req, proofs, limits)
    };
    match run() {
        Ok(p) => node_api::chain::IdAnswer { status: 200, body: serde_json::to_vec(&p).unwrap_or_default() },
        Err(e) => node_api::chain::IdAnswer::error(e.status, e.code, &e.message),
    }
}

/// The oldest Ethereum block whose state the node's source can prove now:
/// [`eth_state_oldest`] of the source's finalized block and `[ethereum]
/// state_keep_blocks`; `None` before the node has a source, or the source
/// a finalized block.
pub fn state_oldest_now(source: Option<&ProveSource>) -> Option<u64> {
    let h = source.and_then(|f| f())?;
    (h.finalized)().map(|f| eth_state_oldest(f, h.settings.limits.state_keep_blocks))
}

/// Whether the node's source proves state at its finalized block now
/// ([`ProofWindow`]); `None` before the node has a source.
pub fn proof_window_now(source: Option<&ProveSource>) -> Option<ProofWindow> {
    let h = source.and_then(|f| f())?;
    Some((h.window)())
}

/// The local API's `GET /api/v1/chain/id/eth/held` (API mode's
/// `/v1/eth/held` over the node's own state) with `data.stateOldest`: the
/// oldest block whose state the node's own source can prove
/// ([`state_oldest_now`], null while it has none), the proof screen's lower
/// bound for an account or its slots (a log's has none); and
/// `data.proofWindow`, whether its servers prove state across that range
/// ([`proof_window_now`]: `ok` back to `stateOldest`, `partial` at the
/// finalized block but not at `stateOldest`, `short` at neither, `unknown`;
/// null without a source): what isn't proved is refused, 409
/// `state_not_held`. Only a 200 whose
/// `data` is an object, the Ethereum input open, gets them. API mode's own
/// `/v1/eth/held` leaves them out: its readers prove from their own sources.
pub fn with_state_oldest(a: IdAnswer, state_oldest: Option<u64>, window: Option<ProofWindow>) -> IdAnswer {
    if a.status != 200 {
        return a;
    }
    let Ok(mut j) = serde_json::from_slice::<J>(&a.body) else { return a };
    let Some(data) = j.get_mut("data").and_then(J::as_object_mut) else { return a };
    data.insert("stateOldest".into(), state_oldest.map_or(J::Null, J::from));
    data.insert("proofWindow".into(), window.map_or(J::Null, |w| J::from(w.word())));
    match serde_json::to_vec(&j) {
        Ok(body) => IdAnswer { status: 200, body },
        Err(_) => a,
    }
}

/// API mode's prove requests per client: fixed windows of a minute and of a
/// UTC day, each against its limit ([`ProveSettings`]); a refused request
/// isn't counted.
#[derive(Debug, Default)]
pub struct RateCounts {
    seen: Mutex<HashMap<String, Window>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Window {
    minute: u64,
    in_minute: u32,
    day: u64,
    in_day: u32,
}

/// The clients the counts keep: past it, the ones whose day ended are
/// dropped, and a new client is refused while every kept one is today's.
pub const RATE_CLIENTS: usize = 65_536;

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 86_400_000;

impl RateCounts {
    /// Counts one request of `client` at `now_ms` (Unix ms): 429
    /// `rate_limited` when its minute's `per_minute` or its day's `per_day`
    /// are used, the message saying when it may ask again.
    pub fn take(&self, client: &str, now_ms: u64, per_minute: u32, per_day: u32) -> Result<(), ApiError> {
        let (minute, day) = (now_ms / MINUTE_MS, now_ms / DAY_MS);
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if !seen.contains_key(client) && seen.len() >= RATE_CLIENTS {
            seen.retain(|_, w| w.day == day);
            if seen.len() >= RATE_CLIENTS {
                let secs = ((day + 1) * DAY_MS - now_ms).div_ceil(1_000);
                return Err(ApiError::new(
                    429,
                    "rate_limited",
                    "too many clients asked for proofs today; try tomorrow",
                )
                .with_retry_after(secs));
            }
        }
        let w = seen.entry(client.to_string()).or_default();
        if w.minute != minute {
            (w.minute, w.in_minute) = (minute, 0);
        }
        if w.day != day {
            (w.day, w.in_day) = (day, 0);
        }
        if w.in_day >= per_day {
            let secs = ((day + 1) * DAY_MS - now_ms).div_ceil(1_000);
            let wait = secs.div_ceil(60);
            return Err(ApiError::new(
                429,
                "rate_limited",
                format!("this client's {per_day} proof requests today are used; the count starts again in {wait} min"),
            )
            .with_retry_after(secs));
        }
        if w.in_minute >= per_minute {
            let wait = ((minute + 1) * MINUTE_MS - now_ms).div_ceil(1_000);
            return Err(ApiError::new(
                429,
                "rate_limited",
                format!("this client's {per_minute} proof requests this minute are used; try again in {wait} s"),
            )
            .with_retry_after(wait));
        }
        w.in_minute += 1;
        w.in_day += 1;
        Ok(())
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// API mode's `POST /v1/eth/prove`: the request counted against its
/// client's rate ([`Request::client`] under the hub's trusted proxies,
/// [`Hub::prove_rate`]); then, while the node's reads for others this
/// minute last ([`ProveHandles::reads`]), the route over the hub's head with
/// the hub's source ([`Hub::set_eth_prove`]): the block within the source's
/// window ([`ProveLimits::outside_finalized`]), refused before any server
/// is asked, and each read of the servers taken from that budget.
pub fn api_mode_answer(hub: &Hub, req: &Request) -> Result<J, ApiError> {
    api_mode_answer_at(hub, req, now_ms())
}

/// [`api_mode_answer`] at `now_ms`.
pub fn api_mode_answer_at(hub: &Hub, req: &Request, now_ms: u64) -> Result<J, ApiError> {
    let Some(h) = hub.eth_prove_source().and_then(|f| f()) else {
        return Err(ApiError::new(503, "source_unavailable", "this node reads no Ethereum proofs"));
    };
    let s = h.settings;
    // The client's requests, keyed on its address (a listed proxy's
    // forwarded one), then the node's reads for every client together.
    hub.prove_rate.take(&req.client(&hub.trusted_proxies()), now_ms, s.per_minute, s.per_day)?;
    if h.reads.left_at(now_ms) == 0 {
        return Err(busy(((now_ms / 60_000 + 1) * 60_000 - now_ms).div_ceil(1_000)));
    }
    let r: EthProveRequest =
        serde_json::from_slice(&req.body).map_err(|e| unprocessable(format!("an EthProveRequest: {e}")))?;
    let views = hub.views().ok_or_else(|| ApiError::unavailable("no chain state yet"))?;
    let base_fees = hub.driver().and_then(|d| (d.read)()).map(|x| x.base_fees.clone());
    let finalized = (h.finalized)().ok_or_else(|| {
        ApiError::new(503, "source_unavailable", "this node's Ethereum source has no finalized block yet")
    })?;
    let limits = ProveLimits { outside_finalized: Some(finalized), ..s.limits };
    // Each read of the servers takes from the node's budget.
    let metered = |ask: &EthProofAsk| {
        let mut ask = ask.clone();
        ask.budget = Some(h.reads.clone());
        (h.proofs)(&ask)
    };
    let p = prove(&views, base_fees.as_deref(), &r, &metered, limits)?;
    serde_json::to_value(&p).map_err(|_| ApiError::new(500, "internal", "the answer couldn't be written"))
}

#[cfg(test)]
mod tests {
    use super::next_draft_nonce;

    #[test]
    fn draft_nonce_advances_within_range() {
        assert_eq!(next_draft_nonce(0), Ok(1));
        assert_eq!(next_draft_nonce(5), Ok(6));
        assert_eq!(next_draft_nonce(u64::MAX - 1), Ok(u64::MAX));
    }

    #[test]
    fn draft_nonce_at_the_limit_is_unprocessable() {
        let err = next_draft_nonce(u64::MAX).unwrap_err();
        assert_eq!((err.status, err.code), (422, "bad_request"));
    }
}
