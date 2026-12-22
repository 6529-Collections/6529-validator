//! The differential fuzzer's seeds (`vectors/fuzz/seeds.json`): inputs a
//! review of the Lean models found worth keeping, each a permanent vector;
//! and its findings (`vectors/fuzz/found.json`): each minimised difference
//! tools/chain-fuzz found, named, with the verdict the spec's text gives,
//! replayed through chain-tx's admission, steps 1 to 8.
//! A `step 6` case is refused, or passed, by chain-tx's stateless checks
//! (`admit`); a `handler` case goes through steps 1 to 10 against a state
//! with P, wallet A bound to it and 10 $fake6529, and fails in its handler.
//! Every case names its code and detail.

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Principal};
use chain_exec::{bindings, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::envelope::{admit, SignedTx};
use chain_tx::hash::{unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, Op, PendingClaim};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use serde_json::Value as Json;

const NETWORK: B32 = [0x65; 32];
const NOW: u64 = 1_800_000_000_000;
const P: B32 = [0x5a; 32];

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn op_of(v: &Json) -> Op {
    match v["type"].as_str().unwrap() {
        "BALANCE_TRANSFER" => Op::BalanceTransfer(BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount: v["amount"].as_str().unwrap().parse().unwrap(),
            recipient_kind: v["recipientKind"].as_u64().unwrap() as u8,
            recipient: b32(&v["recipient"]),
            memo: ZERO32,
        }),
        "PENDING_CLAIM" => Op::PendingClaim(PendingClaim {
            pending_ids: v["pendingIds"].as_array().unwrap().iter().map(b32).collect(),
        }),
        other => panic!("a seed op the replay doesn't build: {other}"),
    }
}

/// The transaction signed by wallet A, for P, or for principal zero when
/// the operation takes one.
fn signed(op: &Op) -> Vec<u8> {
    let a = Wallet::from_seed(b"P61 fuzz seed wallet A");
    let principal = if matches!(op, Op::PendingClaim(_)) { ZERO32 } else { P };
    let h = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: a.key_id(),
        not_before: NOW - 60_000,
        expires_at: NOW + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut t = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures = vec![a.entry(&id)];
    t.encode().unwrap()
}

/// P, with wallet A bound and 10 $fake6529.
fn world() -> State {
    let mut s = State::new();
    typed::put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
    let a = Wallet::from_seed(b"P61 fuzz seed wallet A").address();
    bindings::bind(&mut s, &P, &a, typed::AddressBinding::CLUSTER, ZERO32, 0, 1, &chain_tx::ids::asset_fake6529())
        .unwrap();
    let bk = keys::balance(HolderKind::Principal, &P, &ids::asset_fake6529());
    typed::put(&mut s, &bk, &Balance { amount: 10 * 10u128.pow(18) }).unwrap();
    s
}

#[test]
fn the_fuzz_seeds() {
    let path = format!("{}/vectors/fuzz/seeds.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["format"], "6529-chain-exec-fuzz-seeds/1");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let rules = Rules::with_later_ops(NETWORK);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let want = (
            u16::from_str_radix(c["expect"]["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
            c["expect"]["detail"].as_u64().unwrap() as u32,
        );
        let raw = signed(&op_of(&c["op"]));
        let got = match c["stage"].as_str().unwrap() {
            "step 6" => match admit(&raw, &rules) {
                Ok(_) => (0, 0),
                Err(r) => (r.code, r.detail),
            },
            "handler" => {
                let s = world();
                let block = Block { height: 2, time_ms: NOW };
                let (a, signers) = match tx::admit_signed_at(&s, &raw, &rules, &block, &Native) {
                    Ok(x) => x,
                    Err(Fail::Rule(r)) => panic!("{name}: refused before its handler: {r:?}"),
                    Err(Fail::Stop(e)) => panic!("{name}: {e}"),
                };
                let params = Params::new(chain_tx::rules::Rules::with_later_ops(NETWORK));
                let env = Env {
                    block,
                    params: &params,
                    tdh: &HeldLists::new(),
                    entry_ordinal: &chain_exec::EntryOrdinal::new(),
                };
                match tx::execute_signed(&s, &env, &a, &signers.cosigners).unwrap() {
                    TxOutcome::Executed(e) => {
                        // A failed handler's writes are dropped: only the
                        // envelope's stay, A's Nonce and Receivable.
                        let envelope = [Some(keys::family::NONCE), Some(keys::family::RECEIVABLE)];
                        assert!(e.diff.keys().all(|k| envelope.contains(&keys::family_of(k))), "{name}");
                        (e.code, e.detail)
                    }
                    TxOutcome::Inadmissible(r) => panic!("{name}: inadmissible at step 9: {r:?}"),
                }
            }
            other => panic!("{name}: a stage the replay doesn't know: {other}"),
        };
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn the_fuzzers_findings() {
    use chain_tx::envelope::{check_window, verify_signature};
    let path = format!("{}/vectors/fuzz/found.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["format"], "chain-fuzz-found/1");
    let rules = Rules::with_later_ops(b32(&v["networkId"]));
    let tau: u64 = v["tauMs"].as_str().unwrap().parse().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let raw = chain_tx::hash::unhex(c["signedTx"].as_str().unwrap()).unwrap();
        // Steps 1 to 8 with no state: a keyType-1 signer needs no key.
        let got = admit(&raw, &rules)
            .and_then(|a| check_window(&a.tx.header, tau).map(|_| a))
            .and_then(|a| verify_signature(&a, None, &Native).map(|_| ()));
        let code = u16::from_str_radix(c["expect"]["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let detail = c["expect"]["detail"].as_u64().unwrap() as u32;
        assert_eq!(got.map_err(|r| (r.code, r.detail)), Err((code, detail)), "{name}");
    }
}
