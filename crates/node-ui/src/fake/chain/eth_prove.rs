//! The fake chain's prove route (`POST /api/v1/chain/eth/prove`, rule
//! version 13's "prove this for me"): the shape a real node answers, with
//! made-up proofs, so the screens that ask for an account, its slots or a
//! receipt's log can be drawn and tested.
//!
//! The fake's Ethereum: the chain holds block [`HEAD`] (`"head"`); a block
//! at most three below it is reached by CHILD steps, one further below by
//! HISTORY (the history contract's account and slot, then the header);
//! above it is `not_final`, more than 8,191 below `not_reachable`. Each
//! block's timestamp is 12 s a block before [`HEAD_TIME`]. An account's
//! last byte picks it: a multiple of 3 is a wallet with no code, one more a
//! contract, two more a wallet delegated by EIP-7702 (code `0xef0100` and
//! the delegate's address). A receipt has logs 0 to 3. The fake's source
//! keeps state for [`STATE_KEEP`] blocks below the head, its finalized
//! block (`block.state_oldest`): an account or slot request below that is
//! refused 409 `state_not_held`; a log is proved at any block reached.
//!
//! Held facts: an account whose second-to-last byte is 0x4e, its slots, and
//! a transaction whose hash starts 0x4e, are facts the chain already holds
//! for six more hours. They get no steps and are listed in `held`; when
//! every asked fact is held, the answer has no steps at all, the reach's
//! included.
//!
//! The drafts have API mode's `/v1/draft` keys, the txId a digest of the
//! step, but no signable typed data: the fake takes no submit for them.

use keys::keccak256;
use node_api::chain::{
    eth_state_oldest, Amount, EthBlockRef, EthProve, EthProveAccount, EthProveBlock, EthProveEvent, EthProveHeld,
    EthProveRecord, EthProveRequest, EthProveSlot, EthProveStep, EthProveWhat, EthReach, EthReachVia, IdAnswer,
    ETH_PROVE_CHILD_FIRST, ETH_PROVE_HISTORY_WINDOW, ETH_PROVE_SLOTS_MAX, ETH_STATE_NOT_HELD_WORDS,
};
use serde_json::{json, Value};

use super::{ChainStory, FakeChain};

/// The newest Ethereum head the fake chain holds.
pub const HEAD: u64 = 23_456_789;

/// The blocks below [`HEAD`] whose state the fake's source keeps: fewer
/// than a real node's default (9,950), so a block the chain can reach can
/// still be too old for an account's proof.
pub const STATE_KEEP: u64 = 4_096;
/// Its timestamp, Unix seconds.
pub const HEAD_TIME: u64 = 1_796_000_000;
/// A step's fee, in base units.
const FEE_INPUT: u128 = 2_400_000_000_000_000;
const FEE_CHECKPOINT: u128 = 3_100_000_000_000_000;
/// The history contract (EIP-2935).
const HISTORY: &str = "0x0000f90827f1c53a10cb7a02335b175320002935";

fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn hex_of(s: &str, len: usize) -> Option<Vec<u8>> {
    let t = s.strip_prefix("0x")?;
    if t.len() != 2 * len {
        return None;
    }
    (0..len).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).ok()).collect()
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    keccak256(&parts.concat())
}

fn block_hash(n: u64) -> String {
    hex(&digest(&[&b"fake block"[..], &n.to_be_bytes()[..]]))
}

/// One step as the fake drafts it.
struct Step {
    op_type: u16,
    summary: String,
    body: Value,
    record: Option<(&'static str, String)>,
}

fn input(number: u64, trie: u8, account: &str, key: &str, summary: String) -> Step {
    let node = hex(&digest(&[&b"node"[..], number.to_string().as_bytes(), key.as_bytes(), &[trie][..]]));
    Step {
        op_type: 0x0d02,
        summary,
        body: json!({ "number": number.to_string(), "trie": trie, "account": account, "key": key, "skip": 0, "nodes": [node] }),
        record: None,
    }
}

fn checkpoint(number: u64, via: u8, anchor: u64, summary: String) -> Step {
    let child = if via == 1 { block_hash(number + 1) } else { "0x".to_string() };
    Step {
        op_type: 0x0d01,
        summary,
        body: json!({ "header": block_hash(number), "via": via, "child": child, "anchor": anchor.to_string() }),
        record: Some(("EthHeader", hex(&digest(&[&b"EthHeader"[..], &number.to_be_bytes()[..]])))),
    }
}

fn refuse(status: u16, code: &str, message: &str) -> IdAnswer {
    IdAnswer::error(status, code, message)
}

impl FakeChain {
    /// The fake's answer to `POST /api/v1/chain/eth/prove`.
    pub(super) fn eth_prove_answer(&self, body: &[u8]) -> IdAnswer {
        if matches!(self.story, ChainStory::Off | ChainStory::OffError | ChainStory::CatchingUp | ChainStory::Stopped) {
            return refuse(503, "source_unavailable", "this computer reads no Ethereum proofs");
        }
        let req: EthProveRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return refuse(422, "bad_request", &format!("an EthProveRequest: {e}")),
        };
        if hex_of(&req.signer, 20).is_none() {
            return refuse(422, "bad_request", "signer: 0x and 40 hex digits");
        }
        let number = match req.block {
            EthBlockRef::Head => HEAD,
            EthBlockRef::Number(n) => n,
        };
        if number > HEAD {
            return refuse(409, "not_final", &format!("block {number} is above the finalized block {HEAD}"));
        }
        if HEAD - number > ETH_PROVE_HISTORY_WINDOW {
            return refuse(
                409,
                "not_reachable",
                &format!("the chain holds no Ethereum header within 8,191 blocks above block {number}"),
            );
        }
        if matches!(req.prove, EthProveWhat::Account { .. }) && number < eth_state_oldest(HEAD, STATE_KEEP) {
            return refuse(409, "state_not_held", &format!("{ETH_STATE_NOT_HELD_WORDS} (block {number})"));
        }
        let mut steps = Vec::new();
        let reach = match HEAD - number {
            0 => EthReach { via: EthReachVia::Held, from: number },
            d if d <= ETH_PROVE_CHILD_FIRST => {
                for m in (number..HEAD).rev() {
                    let s = format!("Records Ethereum block {m}'s header, the parent of block {}", m + 1);
                    steps.push(checkpoint(m, 1, 0, s));
                }
                EthReach { via: EthReachVia::Child, from: HEAD }
            }
            _ => {
                let slot = hex(&{
                    let mut w = [0u8; 32];
                    w[24..].copy_from_slice(&(number % 8_191).to_be_bytes());
                    w
                });
                let mut a =
                    input(HEAD, 1, HISTORY, HISTORY, format!("Proves EIP-2935's history contract at block {HEAD}"));
                a.record = Some(("EthAccount", hex(&digest(&[&b"EthAccount"[..], HISTORY.as_bytes()]))));
                let mut s =
                    input(HEAD, 2, HISTORY, &slot, format!("Proves the history contract's slot for block {number}"));
                s.record = Some(("EthSlot", hex(&digest(&[&b"EthSlot"[..], slot.as_bytes()]))));
                steps.push(a);
                steps.push(s);
                steps.push(checkpoint(
                    number,
                    2,
                    HEAD,
                    format!("Records Ethereum block {number}'s header from the history contract"),
                ));
                EthReach { via: EthReachVia::History, from: HEAD }
            }
        };
        let (mut account, mut slots, mut event) = (None, None, None);
        // The reach's steps, before the facts': dropped when every fact is
        // held.
        let reach_steps = steps.len();
        let mut held = Vec::new();
        let held_until = self.wall() + 6 * 3_600_000;
        let mut hold = |family: &str, key: String| {
            held.push(EthProveHeld { family: family.into(), key, expires_ms: held_until });
        };
        match &req.prove {
            EthProveWhat::Account { account: a, slots: asked } => {
                let Some(addr) = hex_of(a, 20) else {
                    return refuse(422, "bad_request", "account: 0x and 40 hex digits");
                };
                let asked = asked.clone().unwrap_or_default();
                if asked.len() > ETH_PROVE_SLOTS_MAX {
                    return refuse(
                        422,
                        "bad_request",
                        &format!("{} slots: at most {ETH_PROVE_SLOTS_MAX}", asked.len()),
                    );
                }
                let a = hex(&addr);
                let is_held = addr[18] == 0x4e;
                if is_held {
                    hold("EthAccount", hex(&digest(&[&b"EthAccount"[..], &addr[..], &number.to_be_bytes()[..]])));
                }
                for k in (1..=2).filter(|_| !is_held) {
                    let mut st = input(
                        number,
                        1,
                        &a,
                        &a,
                        format!("Proves account {a} at Ethereum block {number}: step {k} of 2"),
                    );
                    if k == 2 {
                        st.record = Some((
                            "EthAccount",
                            hex(&digest(&[&b"EthAccount"[..], &addr[..], &number.to_be_bytes()[..]])),
                        ));
                    }
                    steps.push(st);
                }
                let (code, code_hash) = match addr[19] % 3 {
                    0 => (None, keccak256(b"")),
                    1 => {
                        let c = vec![0x60, 0x80, 0x60, 0x40, 0x52];
                        let h = keccak256(&c);
                        (Some(c), h)
                    }
                    _ => {
                        let mut c = vec![0xef, 0x01, 0x00];
                        c.extend_from_slice(&[0x5e; 20]);
                        let h = keccak256(&c);
                        (Some(c), h)
                    }
                };
                account = Some(EthProveAccount {
                    address: a.clone(),
                    exists: true,
                    nonce: u64::from(addr[18]),
                    balance: (u128::from(addr[17]) * 1_000_000_000_000_000).to_string(),
                    code_hash: hex(&code_hash),
                    code: code.map(|c| hex(&c)),
                });
                let mut out = Vec::new();
                for slot in &asked {
                    let Some(sk) = hex_of(slot, 32) else {
                        return refuse(422, "bad_request", "slot: 0x and 64 hex digits");
                    };
                    let sk = hex(&sk);
                    out.push(EthProveSlot { slot: sk.clone(), value: hex(&digest(&[&addr[..], sk.as_bytes()])) });
                    if is_held {
                        hold("EthSlot", hex(&digest(&[&b"EthSlot"[..], &addr[..], sk.as_bytes()])));
                        continue;
                    }
                    let mut st = input(
                        number,
                        2,
                        &a,
                        &sk,
                        format!("Proves slot {sk} of account {a} at Ethereum block {number}"),
                    );
                    st.record = Some(("EthSlot", hex(&digest(&[&b"EthSlot"[..], &addr[..], sk.as_bytes()]))));
                    steps.push(st);
                }
                if !asked.is_empty() {
                    slots = Some(out);
                }
            }
            EthProveWhat::Log { tx, log } => {
                let Some(t) = hex_of(tx, 32) else {
                    return refuse(422, "bad_request", "tx: 0x and 64 hex digits");
                };
                if *log > 3 {
                    return refuse(422, "bad_request", &format!("the receipt has no log {log}"));
                }
                let is_held = t[0] == 0x4e;
                let tx_index = u16::from(t[1]);
                let t = hex(&t);
                event = Some(EthProveEvent {
                    tx_hash: t.clone(),
                    tx_index,
                    log_index: *log,
                    address: hex(&digest(&[&b"fake contract"[..], t.as_bytes()])[..20]),
                    topics: vec![hex(&digest(&[&b"fake topic"[..], t.as_bytes(), &log.to_be_bytes()[..]]))],
                });
                let log_key = hex(&digest(&[&b"EthLog"[..], t.as_bytes(), &log.to_be_bytes()[..]]));
                if is_held {
                    hold("EthLog", log_key.clone());
                }
                for k in (1..=2).filter(|_| !is_held) {
                    steps.push(input(
                        number,
                        3,
                        "0x",
                        &t,
                        format!("Proves log {log} of transaction {t}: the walk to its receipt, step {k} of 4"),
                    ));
                }
                for k in (3..=4).filter(|_| !is_held) {
                    let mut st = input(
                        number,
                        4,
                        "0x",
                        &t,
                        format!("Proves log {log} of transaction {t}: a part of its receipt, step {k} of 4"),
                    );
                    if k == 4 {
                        st.record = Some(("EthLog", log_key.clone()));
                    }
                    steps.push(st);
                }
            }
        }
        if steps.len() == reach_steps {
            steps.clear();
        }
        let wall = self.wall();
        let valid_until = wall + 3_600_000;
        let first = req.nonce.unwrap_or(7);
        let mut out = Vec::new();
        let mut records = Vec::new();
        let mut total: u128 = 0;
        for (i, st) in steps.into_iter().enumerate() {
            let n = i as u32 + 1;
            let fee = if st.op_type == 0x0d01 { FEE_CHECKPOINT } else { FEE_INPUT };
            total += fee;
            let tx_id = hex(&digest(&[&b"fake step"[..], st.body.to_string().as_bytes(), &n.to_be_bytes()[..]]));
            if let Some((family, key)) = st.record {
                records.push(EthProveRecord { family: family.into(), key, after_step: n });
            }
            let name = if st.op_type == 0x0d01 { "EXTERNAL_CHECKPOINT_SUBMIT" } else { "EXTERNAL_INPUT_SUBMIT" };
            out.push(EthProveStep {
                n,
                op: name.into(),
                op_type: format!("0x{:04x}", st.op_type),
                summary: st.summary,
                draft: json!({
                    "txId": tx_id,
                    "opType": st.op_type,
                    "opName": name,
                    "opVersion": 1,
                    "typedData": null,
                    "unsigned": "0x",
                    "envelope": { "header": { "nonce": (first + u64::from(n) - 1).to_string(), "nonceLane": req.nonce_lane, "expiresAt": valid_until.to_string(), "maxFee": fee.to_string() } },
                    "signatures": [{ "signer": req.signer }],
                    "fee": { "maxFee": fee.to_string() },
                }),
                body: st.body,
                fee: Amount(fee),
            });
        }
        let p = EthProve {
            block: EthProveBlock {
                number,
                hash: block_hash(number),
                timestamp: HEAD_TIME - 12 * (HEAD - number),
                held: number == HEAD,
                state_oldest: eth_state_oldest(HEAD, STATE_KEEP),
            },
            reach,
            steps: out,
            fee_total: Amount(total),
            records,
            valid_until,
            nonce_window: 16,
            account,
            slots,
            event,
            held,
        };
        IdAnswer { status: 200, body: serde_json::to_vec(&p).unwrap_or_default() }
    }
}
