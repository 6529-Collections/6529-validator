//! The engine's routes beside the fake node's (node-ui's `FakeChain`, the
//! answers chain-fe's pages are built on): the same requests answered the
//! same way where the data allows.
//!
//! - **The signed digest**: a transfer the engine drafts, rebuilt as the
//!   fake's header and body, hashes to the same txId under the fake's
//!   hand-written EIP-712 as under chain-tx's schema table. So the page's
//!   check that a wallet signed its draft holds on both.
//! - **The typed data**: the same EIP-712 types, member for member, the
//!   same domain and message keys, and the same fixed header fields.
//! - **The chain's figures**: rule version 1 at the floors gives the same
//!   fees, vesting rules, slot, epoch and finality time.
//! - **The refusals**: each bad request is the same status, and each
//!   refusal the same code.
//!
//! The two differences this test first found are fixed in the fake
//! (chain-fe's draft A): its asset id is chain-tx's, and with no network
//! announced it says `not_open` first, as the engine does.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use chain_api::chain::ChainInfo;
use chain_api::{AskFn, EngineChainApi, ReadFn};
use chain_node::read::ports::Reading;
use chain_node::read::{AccountRead, ChainRead, KeyRead, Point, RosterRead};
use chain_node::store::index::Index;
use chain_state::State;
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use node_api::chain::{Amount, ChainApi, ChainApiError, ChainState, SignedDraft, TransferDraft, TransferDraftRequest};
use node_api::hex::{h32, parse32};
use node_ui::fake::chain::{transfer_digest, Body, ChainStory, FakeChain, Header, PAID};
use node_ui::fake::ACCOUNT;
use serde_json::Value;

/// The live chain's NETWORK_ID, 6529-chain-1's, which the fake's main
/// network names as a node on the chain does.
const NID: B32 = chain_tx::ids::NETWORK_ID_CHAIN_1;
/// A live day of the fake's, and the moment both sides draft at.
const DAY: u32 = 20_780;
const NOW: u64 = DAY as u64 * DAY_MS + 14 * 3_600_000;
const E: u128 = 1_000_000_000_000_000_000;

struct NoLists;

impl RosterRead for NoLists {
    fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
        None
    }
}

fn wallet() -> [u8; 20] {
    let mut a = [0u8; 20];
    let hex = ACCOUNT.trim_start_matches("0x");
    for (i, o) in a.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    a
}

fn sched() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, 20_769 * DAY_MS)], NID)
}

fn info(network: Option<B32>) -> ChainInfo {
    let fake = FakeChain::new(ChainStory::Live, DAY, NOW, "Mac mini").chain();
    ChainInfo {
        state: ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: network,
        registry_domain: [0x77; 32],
        start_day: Some(20_769),
        start_ms: fake.start_time,
        currency: fake.currency,
        switch: None,
        catch_up: None,
        schedule: Some(Arc::new(sched())),
        sync: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        refetch: None,
        tdh_days: None,
    }
}

/// The engine's routes over a read at `NOW` of the fake's account,
/// holding `spendable`, at the floors, with a driver whose head has no
/// nonce record.
fn engine(network: Option<B32>, spendable: u128) -> EngineChainApi {
    let s = Arc::new(sched());
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&wallet());
    let key = KeyRead { key_id: [0x61; 32], own: true, named: true, share: 10_000, ..KeyRead::default() };
    let acc = AccountRead {
        account: word,
        address: Some(wallet()),
        spendable,
        keys: vec![key],
        day: DAY,
        ..AccountRead::default()
    };
    let fee_rules = chain_node::read::fee_rules_of(&Rules::v1(NID)).unwrap();
    let head_slot = (NOW - 20_769 * DAY_MS) / 30_000;
    let point = Point { root: [1; 32], slot: head_slot, height: head_slot, time_ms: NOW };
    let read = Arc::new(ChainRead {
        head: point,
        finalized: point,
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: point,
        safe_epoch: 0,
        above_final: BTreeSet::new(),
        base_fees: chain_api::fees::floors(&fee_rules),
        schedule: s.clone(),
        own: Arc::new(Vec::new()),
        accounts: vec![acc],
        day: None,
        state_records: 0,
        index: Arc::new(RwLock::new(Index::in_memory())),
        at_ms: NOW,
        days: Default::default(),
    });
    let read_fn: ReadFn = Arc::new(move || Some(read.clone()));
    let head = Arc::new(State::new());
    let ask: AskFn = Arc::new(move |q| {
        q(&Reading {
            head: &*head,
            head_root: [1; 32],
            finalized: &*head,
            finalized_root: [1; 32],
            schedule: &s,
            rosters: &NoLists,
            blocks: &chain_node::read::NoBlocks,
            tdh: None,
        });
        true
    });
    EngineChainApi::new(read_fn, Arc::new(move || info(network))).with_ask(ask)
}

/// The engine's routes with the chain in  on this computer.
fn engine_in(network: Option<B32>, state: ChainState) -> EngineChainApi {
    let read: ReadFn = Arc::new(|| None);
    EngineChainApi::new(read, Arc::new(move || ChainInfo { state, ..info(network) }))
}

fn fake(story: ChainStory) -> FakeChain {
    FakeChain::new(story, DAY, NOW, "Mac mini").with_wall_clock(NOW)
}

fn draft_of(api: &dyn ChainApi) -> TransferDraft {
    api.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(1_000 * E))).expect("a draft")
}

fn u(v: &Value) -> u128 {
    v.as_str().map(|s| s.parse().unwrap()).or_else(|| v.as_u64().map(u128::from)).expect("a number")
}

fn b(v: &Value) -> B32 {
    parse32(v.as_str().expect("hex")).expect("32 bytes")
}

/// The engine's draft rebuilt as the fake's header and body hashes, under
/// the fake's own EIP-712, to the engine's txId.
#[test]
fn the_engines_draft_hashes_to_its_tx_id_under_the_fakes_eip712() {
    let api = engine(Some(NID), 1_000_000 * E);
    let d = draft_of(&api);
    let m = &d.typed_data["message"];
    let header = Header {
        rule_version: u(&m["header"]["ruleVersion"]) as u32,
        principal: b(&m["header"]["principal"]),
        key_id: b(&m["header"]["keyId"]),
        nonce: u(&m["header"]["nonce"]) as u64,
        not_before: u(&m["header"]["notBefore"]) as u64,
        expires_at: u(&m["header"]["expiresAt"]) as u64,
        max_fee: u(&m["header"]["maxFee"]),
        max_work: u(&m["header"]["maxWork"]) as u64,
    };
    let body = Body {
        asset_id: b(&m["body"]["assetId"]),
        amount: u(&m["body"]["amount"]),
        recipient: b(&m["body"]["recipient"]),
    };
    assert_eq!(transfer_digest(&NID, &header, &body), d.tx_id);
}

/// Both drafts carry the same EIP-712 types, member for member, the same
/// domain, message keys and fixed header fields, the same fee figures and
/// the same validity window.
#[test]
fn both_drafts_have_the_same_typed_data() {
    let fake_network = parse32(fake(ChainStory::Live).chain().network_id.as_deref().unwrap()).unwrap();
    assert_eq!(fake_network, NID, "the fake's main network is chain-tx's");
    let ours = draft_of(&engine(Some(NID), 1_000_000 * E));
    let theirs = draft_of(&fake(ChainStory::Live));
    assert_eq!(ours.typed_data["types"], theirs.typed_data["types"]);
    assert_eq!(ours.typed_data["primaryType"], theirs.typed_data["primaryType"]);
    assert_eq!(ours.typed_data["domain"], theirs.typed_data["domain"]);
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let (mo, mt) = (&ours.typed_data["message"], &theirs.typed_data["message"]);
    assert_eq!(keys(&mo["header"]), keys(&mt["header"]));
    assert_eq!(keys(&mo["body"]), keys(&mt["body"]));
    for f in [
        "ruleVersion",
        "principal",
        "keyType",
        "keyId",
        "authRef",
        "nonceLane",
        "notBefore",
        "expiresAt",
        "ethRefNumber",
        "ethRefHash",
        "feeMode",
        "sponsorRef",
        "maxFee",
        "maxWork",
        "tipPerRU",
    ] {
        assert_eq!(mo["header"][f], mt["header"][f], "header field {f}");
    }
    for f in ["amount", "recipientKind", "recipient", "memo"] {
        assert_eq!(mo["body"][f], mt["body"][f], "body field {f}");
    }
    assert_eq!(ours.fee, theirs.fee);
    assert_eq!(ours.expires, theirs.expires);
}

/// Both name chain-tx's derived $fake6529 id, which a real transfer
/// names, in the draft and in the chain's currency (the fake since chain-fe's
/// draft A; it was a label before).
#[test]
fn both_name_the_chains_asset_id() {
    let ours = draft_of(&engine(Some(NID), 1_000_000 * E));
    let theirs = draft_of(&fake(ChainStory::Live));
    assert_eq!(b(&ours.typed_data["message"]["body"]["assetId"]), chain_tx::ids::asset_fake6529());
    assert_eq!(ours.typed_data["message"]["body"]["assetId"], theirs.typed_data["message"]["body"]["assetId"]);
    assert_eq!(engine(Some(NID), 0).chain().currency.asset_id, fake(ChainStory::Live).chain().currency.asset_id);
}

/// Rule version 1 at the floors: the same fees, vesting rules, slot,
/// epoch, finality time and currency on both.
#[test]
fn both_give_the_same_chain_figures() {
    let ours = engine(Some(NID), 0).chain();
    let theirs = fake(ChainStory::Live).chain();
    assert_eq!(ours.fees, theirs.fees);
    assert_eq!(ours.rules, theirs.rules);
    assert_eq!(
        (ours.rule_version, ours.slot_ms, ours.epoch_slots, ours.final_after_ms),
        (theirs.rule_version, theirs.slot_ms, theirs.epoch_slots, theirs.final_after_ms)
    );
    assert_eq!(ours.hide_block_turns_upload, theirs.hide_block_turns_upload, "Settings' upload figure");
    assert_eq!(
        (ours.currency.symbol, ours.currency.decimals, ours.currency.test),
        (theirs.currency.symbol, theirs.currency.decimals, theirs.currency.test)
    );
    assert_eq!(ours.network_id, theirs.network_id);
}

fn code(r: Result<impl core::fmt::Debug, ChainApiError>) -> String {
    match r {
        Err(ChainApiError::Refused(r)) => r.code,
        Err(ChainApiError::BadRequest(_)) => "400".into(),
        Err(ChainApiError::NotFound) => "404".into(),
        Err(ChainApiError::Unavailable) => "503".into(),
        Ok(v) => format!("ok {v:?}").chars().take(2).collect(),
    }
}

/// Each bad request is the same status on both, and each refusal the same
/// code.
#[test]
fn both_refuse_the_same_requests_the_same_way() {
    let ours = engine(Some(NID), 1_000 * E);
    let theirs = fake(ChainStory::Live);
    let both = |f: &dyn Fn(&dyn ChainApi) -> String| (f(&ours), f(&theirs));
    let draft = |to: &str, amount: u128| {
        let to = to.to_string();
        move |api: &dyn ChainApi| code(api.draft_transfer(TransferDraftRequest::new(to.clone(), Amount(amount))))
    };
    for (what, f) in [
        ("to its own wallet", Box::new(draft(ACCOUNT, E)) as Box<dyn Fn(&dyn ChainApi) -> String>),
        ("more than it holds", Box::new(draft(PAID, 1_000_000 * E))),
        ("an amount of 0", Box::new(draft(PAID, 0))),
        ("a bad address", Box::new(draft("0x12", E))),
    ] {
        let (o, t) = both(&*f);
        assert_eq!(o, t, "a draft {what}");
    }
    let unknown = |api: &dyn ChainApi| {
        code(api.submit_transfer(SignedDraft {
            draft_id: "d-unknown".into(),
            signature: format!("0x{}", "11".repeat(65)),
            proof: None,
        }))
    };
    assert_eq!(both(&unknown), ("draft_expired".into(), "draft_expired".into()));
    let bad_sig = |api: &dyn ChainApi| {
        code(api.submit_transfer(SignedDraft { draft_id: "d-x".into(), signature: "0x12".into(), proof: None }))
    };
    assert_eq!(both(&bad_sig), ("400".into(), "400".into()));
    let no_tx = |api: &dyn ChainApi| code(api.transfer(&h32(&[0x99; 32])));
    assert_eq!(both(&no_tx), ("404".into(), "404".into()));
    let bad_addr = |api: &dyn ChainApi| code(api.address("nope"));
    assert_eq!(both(&bad_addr), ("400".into(), "400".into()));
    let d = |api: &dyn ChainApi| code(api.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(E))));
    // Announced, before the start: the chain takes no transfer yet.
    let before = engine_in(Some(NID), ChainState::BeforeStart);
    assert_eq!((d(&before), d(&fake(ChainStory::Announced))), ("400".into(), "400".into()));
    // Catching up: the engine can't answer in time.
    let catching = engine_in(Some(NID), ChainState::CatchingUp);
    assert_eq!((d(&catching), d(&fake(ChainStory::CatchingUp))), ("503".into(), "503".into()));
    // No network announced: not_open before any other check, for a draft
    // and a submit.
    let closed = engine(None, 1_000 * E);
    assert_eq!((d(&closed), d(&fake(ChainStory::NoGenesis))), ("not_open".into(), "not_open".into()));
    let s = |api: &dyn ChainApi| {
        code(api.submit_transfer(SignedDraft {
            draft_id: "d-x".into(),
            signature: format!("0x{}", "11".repeat(65)),
            proof: None,
        }))
    };
    assert_eq!((s(&closed), s(&fake(ChainStory::NoGenesis))), ("not_open".into(), "not_open".into()));
    // The engine off in config.toml, as the fake's off story is: no awards
    // to show.
    let off_info =
        ChainInfo { state: ChainState::Off, reason: Some(node_api::chain::ChainReason::Config), ..info(Some(NID)) };
    let off = EngineChainApi::new(Arc::new(|| None), Arc::new(move || off_info.clone()));
    assert_eq!((code(off.awards()), code(fake(ChainStory::Off).awards())), ("404".into(), "404".into()));
}
