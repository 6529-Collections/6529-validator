//! The chain routes over real sockets, against a recording stand-in for
//! the chain engine:
//! - the caller's right first, then 404 with no chain or on the grant page;
//! - reads open on loopback and behind a session on a LAN bind;
//! - writes behind the bearer, or a session with CSRF and Origin, and JSON;
//! - each route's query and body checked and handed to the right
//!   `ChainApi` call, addresses and IDs in lower case;
//! - each `ChainApiError` mapped to its status.

use node_api::chain::*;
use node_api::DataDir;
use node_ui::fake::{FakeNode, Scenario};
use node_ui::{start, start_sign_page, UiHandle, UiParams};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const A: &str = "0xa0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
const ID: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const GONE: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const REFUSED: &str = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const BUSY: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Records every call. The transfer GONE is NotFound, any other ID is a
/// BadRequest; a draft to REFUSED is refused and one to BUSY unavailable.
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<String>>,
}

impl Recorder {
    fn log(&self, s: String) {
        self.calls.lock().unwrap().push(s);
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn view() -> ChainView {
    serde_json::from_value(serde_json::json!({
        "state": "live", "reason": null, "rule_version": 1, "network_id": ID, "registry_domain": ID,
        "proposes": true, "proposes_why": null, "start_day": 1, "start_date": "2026-11-17", "start_time": null, "head": null,
        "finalized": null, "catch_up": null, "slot_ms": 30000, "epoch_slots": 8, "final_after_ms": 600000,
        "currency": { "symbol": "$fake6529", "asset_id": ID, "decimals": 18, "test": true },
        "switch": null, "rules": { "vest_divisor": 91, "vest_dust": "1" },
        "fees": { "base": [], "transfer_estimate": "1", "transfer_max_work": 143200, "transfer_most": "2" }
    }))
    .unwrap()
}

fn refusal() -> Refusal {
    Refusal { code: "0x0305".into(), detail: 0, words: "Not enough to pay the fee.".into() }
}

impl ChainApi for Recorder {
    fn offer_storage(&self, offer: StorageOffer) -> Result<StorageQueued, ChainApiError> {
        assert_eq!(offer.parent_root, GONE);
        assert_eq!(offer.max_fee, "123");
        assert_eq!(offer.signed_tx, "0xab");
        assert_eq!(offer.attachment, "0xcd");
        self.log(format!("storage {}", offer.slot));
        Ok(StorageQueued { slot: offer.slot, queued_tx_id: offer.tx_id })
    }

    fn finalized_record(&self) -> Result<String, ChainApiError> {
        self.log("record".into());
        Ok("0x01ab".into())
    }
    fn evidence_blocks(&self, range: EvidenceRange) -> Result<EvidenceBlocks, ChainApiError> {
        let (from, limit) = range.bounds();
        self.log(format!("blocks {from} {limit}"));
        if from == 2 {
            return Err(ChainApiError::Unavailable);
        }
        Ok(EvidenceBlocks { record: "0x01ab".into(), tip_height: 1, tip_root: ID.into(), blocks: vec!["0x01".into()] })
    }
    fn evidence_state(&self, at: &EvidenceAt) -> Result<EvidenceState, EvidenceError> {
        self.log(format!("state {} {:?} {}", at.height(), at.day(), at.keys().join(",")));
        match at.height() {
            1 => Err(EvidenceError::Pruned),
            2 => Err(EvidenceError::Disabled),
            3 => Err(EvidenceError::Unavailable),
            _ => Ok(EvidenceState {
                format: "evidence-state-v1".into(),
                network_id: ID.into(),
                registry_domain: ID.into(),
                activation_id: ID.into(),
                anchor_root: GONE.into(),
                genesis_files_root: ID.into(),
                height: at.height(),
                root: node_api::hex::h32(&at.root()),
                slot: 4,
                epoch: 1,
                time_ms: 10000,
                cycle_day: 0,
                rule_version: 1,
                schedule_root: ID.into(),
                schedule_prefix: "0x0001".into(),
                block: "0x01".into(),
                words: std::array::from_fn(|_| ID.into()),
                history: "0x02".into(),
                results: Vec::new(),
                proofs: Vec::new(),
                roster: None,
                finalized_height: 3,
                finalized_root: GONE.into(),
                tip_height: at.height(),
                tip_root: ID.into(),
            }),
        }
    }
    fn finalized_proofs(&self, keys: &FinalizedKeys) -> Result<FinalizedBundle, ChainApiError> {
        self.log(format!("proofs {}", keys.keys().join(",")));
        if keys.keys()[0] == "0xffff" {
            return Err(ChainApiError::Unavailable);
        }
        let proofs = keys
            .keys()
            .iter()
            .map(|key| FinalizedProof { key: key.clone(), member: key == "0x0c1a", state_proof: "0x4114".into() })
            .collect();
        Ok(FinalizedBundle { record: "0x01ab".into(), proofs })
    }
    fn chain(&self) -> ChainView {
        self.log("chain".into());
        view()
    }
    fn awards(&self) -> Result<AwardsView, ChainApiError> {
        self.log("awards".into());
        Err(ChainApiError::NotFound)
    }
    fn award_days(&self, from: Option<u32>, to: Option<u32>) -> Result<AwardDays, ChainApiError> {
        self.log(format!("award_days {from:?} {to:?}"));
        Ok(AwardDays { account: A.into(), days: vec![] })
    }
    fn network_days(&self, from: Option<u32>, to: Option<u32>, limit: u32) -> Result<NetworkDays, ChainApiError> {
        self.log(format!("network_days {from:?} {to:?} {limit}"));
        Err(ChainApiError::NotFound)
    }
    fn network_day(&self, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError> {
        self.log(format!("network_day {day} {after} {limit}"));
        Err(ChainApiError::NotFound)
    }
    fn network_blocks(
        &self,
        day: u32,
        after_slot: Option<u64>,
        limit: u32,
        proposer: Option<&str>,
    ) -> Result<NetworkBlocks, ChainApiError> {
        self.log(match proposer {
            None => format!("network_blocks {day} {after_slot:?} {limit}"),
            Some(p) => format!("network_blocks {day} {after_slot:?} {limit} {p}"),
        });
        Err(ChainApiError::NotFound)
    }
    fn transfers(&self, before: Option<&str>, limit: usize) -> Result<TransferList, ChainApiError> {
        self.log(format!("transfers {before:?} {limit}"));
        Ok(TransferList { transfers: vec![], more: false, next: None })
    }
    fn transfer(&self, id: &str) -> Result<Transfer, ChainApiError> {
        self.log(format!("transfer {id}"));
        Err(if id == GONE {
            ChainApiError::NotFound
        } else {
            ChainApiError::BadRequest("no such transfer here".into())
        })
    }
    fn address(&self, address: &str) -> Result<AddressView, ChainApiError> {
        self.log(format!("address {address}"));
        Ok(AddressView { address: address.into(), own: false, last_sent: None, signed: true })
    }
    fn draft_transfer(&self, request: TransferDraftRequest) -> Result<TransferDraft, ChainApiError> {
        self.log(format!("draft_transfer {} {}", request.to, request.amount));
        match request.to.as_str() {
            REFUSED => Err(ChainApiError::Refused(refusal())),
            BUSY => Err(ChainApiError::Unavailable),
            _ => Ok(TransferDraft {
                draft_id: "d-1".into(),
                typed_data: serde_json::json!({}),
                tx_id: ID.into(),
                fee: DraftFee { estimate: Amount(1), most: Amount(2) },
                expires: 9,
                replaces: None,
                duplicate_of: None,
                sponsor: None,
            }),
        }
    }
    fn submit_transfer(&self, signed: SignedDraft) -> Result<Submitted, ChainApiError> {
        self.log(format!("submit_transfer {}", signed.draft_id));
        Ok(Submitted { id: ID.into() })
    }
    fn me(&self) -> Result<ChainMe, ChainApiError> {
        self.log("me".into());
        Ok(ChainMe { keys: vec![], wallet: None })
    }
    fn authorization(&self, wallet: &str) -> Result<AuthorizationView, ChainApiError> {
        self.log(format!("authorization {wallet}"));
        Err(ChainApiError::NotFound)
    }
    fn draft_authorization(&self, request: AuthorizationDraftRequest) -> Result<AuthorizationDraft, ChainApiError> {
        self.log(format!("draft_authorization {}", request.wallet));
        Err(ChainApiError::Refused(refusal()))
    }
    fn submit_authorization(&self, signed: SignedDraft) -> Result<AuthorizationSubmitted, ChainApiError> {
        self.log(format!("submit_authorization {}", signed.draft_id));
        Ok(AuthorizationSubmitted { id: ID.into(), state: AuthorizationState::Sent })
    }
    fn find(&self, q: &str) -> Result<Find, ChainApiError> {
        self.log(format!("find {q}"));
        Ok(Find { q: q.into(), matches: vec![], as_of: AsOf { height: 0, time: 0, final_: true } })
    }
    fn block(&self, id: &BlockId) -> Result<ChainBlock, ChainApiError> {
        self.log(format!("block {id:?}"));
        Err(ChainApiError::NotFound)
    }
    fn tx(&self, id: &str) -> Result<TxView, ChainApiError> {
        self.log(format!("tx {id}"));
        Err(ChainApiError::NotFound)
    }
    fn account(&self, account: &str) -> Result<ChainAccount, ChainApiError> {
        self.log(format!("account {account}"));
        Err(ChainApiError::Unavailable)
    }
    fn account_transfers(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TransferList, ChainApiError> {
        self.log(format!("account_transfers {account} {before:?} {limit}"));
        Ok(TransferList { transfers: vec![], more: false, next: None })
    }
    fn account_txs(&self, account: &str, before: Option<&str>, limit: usize) -> Result<TxList, ChainApiError> {
        self.log(format!("account_txs {account} {before:?} {limit}"));
        Ok(TxList {
            transactions: vec![],
            more: false,
            complete: true,
            ratings_received_from: None,
            returns: vec![],
            as_of: AsOf { height: 0, time: 0, final_: true },
        })
    }
    fn chain_days(&self) -> Result<ChainDays, ChainApiError> {
        self.log("chain_days".into());
        Ok(ChainDays::inactive(Some(20_781), Some("2026-11-24".into())))
    }

    /// API mode's answer as it comes: a refusal for the wallet `GONE_WALLET`,
    /// else a stand-in envelope.
    fn identity_route(&self, method: &str, route: &str, query: &[(String, String)], body: &[u8]) -> IdAnswer {
        let q: Vec<String> = query.iter().map(|(k, v)| format!("{k}={v}")).collect();
        self.log(format!("identity {method} {route} [{}] {}", q.join("&"), String::from_utf8_lossy(body)));
        if route.ends_with(GONE_WALLET) {
            return IdAnswer::error(404, "not_found", "no identity has the wallet");
        }
        if route == "submit" {
            return IdAnswer::error(422, "inadmissible", "0x210D IMPORT_RUNNING, detail 0");
        }
        IdAnswer { status: 200, body: br#"{"read":{"at":"finalized","height":7},"data":{"ok":true}}"#.to_vec() }
    }
    /// The document store's answer: a stand-in `data`, the call recorded
    /// with its body's length.
    fn docs_route(&self, method: &str, route: &str, body: &[u8]) -> IdAnswer {
        self.log(format!("docs {method} {route} {}", body.len()));
        IdAnswer { status: 200, body: br#"{"data":{"ok":true}}"#.to_vec() }
    }
    /// A document read, recorded with its query when it has one.
    fn docs_read(&self, route: &str, query: &[(String, String)]) -> IdAnswer {
        let q: Vec<String> = query.iter().map(|(k, v)| format!(" {k}={v}")).collect();
        self.log(format!("docs GET {route} 0{}", q.concat()));
        IdAnswer { status: 200, body: br#"{"data":{"ok":true}}"#.to_vec() }
    }
    /// A made-up PNG for the picture `ID`; any other is 404.
    fn media(&self, id: &str) -> MediaAnswer {
        self.log(format!("media {id}"));
        if id != ID {
            return MediaAnswer::error(404, "not_found", "This computer doesn't keep that picture.");
        }
        MediaAnswer { status: 200, content_type: "image/png", body: b"\x89PNG\r\n\x1a\nmade-up".to_vec() }
    }
    fn roster(&self) -> Result<ChainRoster, ChainApiError> {
        self.log("roster".into());
        Ok(ChainRoster {
            day: 20_780,
            date: "2026-11-23".into(),
            state: ChainState::Live,
            held: true,
            accounts: 1,
            validators: 1,
            w: Amount(100),
            active: 1,
            active_accounts: 1,
            keys: vec![ChainRosterKey {
                key_id: ID.into(),
                key_code: "9f3a2c71".into(),
                account: A.into(),
                weight: Amount(100),
                active: true,
                first: false,
            }],
            as_of: AsOf { height: 9, time: 9, final_: false },
        })
    }
}

/// A wallet with no identity, for the identity routes' 404.
const GONE_WALLET: &str = "0x0000000000000000000000000000000000000001";

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

fn raw(addr: SocketAddr, request: &str) -> Reply {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let (headers, body) = text.split_once("\r\n\r\n").map(|(h, b)| (h.to_string(), b.to_string())).unwrap_or_default();
    Reply { status, headers, body }
}

fn send(addr: SocketAddr, method: &str, path: &str, body: &str, extra: &str) -> Reply {
    raw(
        addr,
        &format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
            addr.port(),
            body.len()
        ),
    )
}

fn get(addr: SocketAddr, path: &str, extra: &str) -> Reply {
    send(addr, "GET", path, "", extra)
}

fn post(addr: SocketAddr, path: &str, body: &str, extra: &str) -> Reply {
    send(addr, "POST", path, body, extra)
}

fn serve(name: &str, lan: bool) -> (UiHandle, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("node-ui-chain-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let fake = Arc::new(FakeNode::new(Scenario::Window));
    // A LAN bind is one off loopback, as the existing LAN test binds it.
    let bind = if lan { "0.0.0.0:0" } else { "127.0.0.1:0" };
    let h = start(UiParams { bind: bind.parse().unwrap(), lan, data: DataDir::new(&dir) }, fake).unwrap();
    (h, dir)
}

/// Follows the login link: the session cookie and its CSRF token.
fn login(h: &UiHandle) -> (String, String) {
    let a: SocketAddr = format!("127.0.0.1:{}", h.local_addr.port()).parse().unwrap();
    let path = h.login_url.split_once(&a.port().to_string()).unwrap().1;
    let r = get(a, path, "");
    let cookie = r.headers.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).unwrap();
    let pair = cookie.split(';').next().unwrap().to_string();
    let s = get(a, "/api/v1/session", &format!("Cookie: {pair}\r\n"));
    let v: serde_json::Value = serde_json::from_str(&s.body).unwrap();
    (pair, v["csrf"].as_str().unwrap().to_string())
}

#[test]
fn storage_offer_needs_a_private_write_and_one_bounded_envelope() {
    let (h, dir) = serve("storage-offer", false);
    let a = h.local_addr;
    let path = "/api/v1/chain/storage-offer";
    let json = "Content-Type: application/json\r\n";
    let auth = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let bearer = format!("{auth}{json}");
    let body = serde_json::json!({
        "slot": 81, "parentRoot": GONE, "txId": ID, "maxFee": "123", "signedTx": "0xab", "attachment": "0xcd"
    })
    .to_string();
    assert_eq!(post(a, path, &body, &bearer).status, 404);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    assert_eq!(get(a, path, &bearer).status, 405);
    assert_eq!(post(a, path, &body, json).status, 401);
    assert_eq!(post(a, path, &body, &auth).status, 415);
    let (cookie, csrf) = login(&h);
    let session = format!("{json}Cookie: {cookie}\r\nOrigin: http://127.0.0.1:{}\r\n", a.port());
    assert_eq!(post(a, path, &body, &session).status, 403);
    assert_eq!(post(a, &format!("{path}?queue=2"), &body, &bearer).status, 400);
    for bad in [
        "{}".to_string(),
        body.replacen('{', r#"{"unknown":true,"#, 1),
        body.replacen('{', r#"{"slot":81,"#, 1),
        format!("{body}{}", " ".repeat(42 * 1024)),
    ] {
        assert_eq!(post(a, path, &bad, &bearer).status, 400);
    }
    assert!(rec.calls().is_empty());
    for headers in [bearer, format!("{session}X-CSRF-Token: {csrf}\r\n")] {
        let reply = post(a, path, &body, &headers);
        assert_eq!(reply.status, 200);
        assert!(reply.headers.contains("Cache-Control: no-store"));
        let queued = serde_json::from_str::<serde_json::Value>(&reply.body).unwrap();
        assert_eq!(queued, serde_json::json!({"slot":81,"queuedTxId": ID}));
    }
    assert_eq!(rec.calls(), ["storage 81", "storage 81"]);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn finalized_record_is_a_private_read_with_only_optional_state_keys() {
    let (h, dir) = serve("finalized-record", false);
    let a = h.local_addr;
    let path = "/api/v1/chain/finalized-record";
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    assert_eq!(get(a, path, &bearer).status, 404);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    assert_eq!(get(a, path, "").status, 401);
    let (cookie, csrf) = login(&h);
    assert_eq!(get(a, path, &format!("Cookie: {cookie}\r\n")).status, 403);
    assert_eq!(post(a, path, "{}", &bearer).status, 405);
    assert_eq!(get(a, &format!("{path}?at=head"), &bearer).status, 400);
    assert_eq!(send(a, "GET", path, "{}", &bearer).status, 400);
    let keys = format!("{path}?key=0x0C1A&key=0x0001");
    assert_eq!(get(a, &keys, "").status, 401);
    assert_eq!(get(a, &keys, &format!("Cookie: {cookie}\r\n")).status, 403);
    assert_eq!(send(a, "GET", &keys, "{}", &bearer).status, 400);
    for query in [
        "key=0x0102&height=10",
        "key=0x01",
        "key=0x0c1a&key=0x0C1A",
        "key=0x0101&key=0x0102&key=0x0103&key=0x0104&key=0x0105",
    ] {
        assert_eq!(get(a, &format!("{path}?{query}"), &bearer).status, 400);
    }
    assert!(rec.calls().is_empty());
    for auth in [bearer, format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n")] {
        let r = get(a, path, &auth);
        assert_eq!(r.status, 200);
        assert!(r.headers.contains("Cache-Control: no-store"));
        assert_eq!(r.body, r#"{"record":"0x01ab"}"#);
        let r = get(a, &keys, &auth);
        assert_eq!(r.status, 200);
        assert!(r.headers.contains("Cache-Control: no-store"));
        let b: FinalizedBundle = serde_json::from_str(&r.body).unwrap();
        assert_eq!(b.record, "0x01ab");
        assert_eq!(b.proofs.len(), 2);
        assert!(b.proofs[0].member && !b.proofs[1].member);
        assert_eq!(b.proofs[1].state_proof, "0x4114");
        assert_eq!(get(a, &format!("{path}?key=0xffff"), &auth).status, 503);
    }
    assert_eq!(rec.calls(), ["record", "proofs 0x0c1a,0x0001", "proofs 0xffff"].repeat(2));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn evidence_blocks_need_a_private_read_and_a_bounded_range() {
    let (h, dir) = serve("evidence-blocks", false);
    let a = h.local_addr;
    let path = "/api/v1/chain/evidence-blocks";
    let url = format!("{path}?from_height=1&limit=16");
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let (cookie, _) = login(&h);
    assert_eq!(get(a, &url, "").status, 401);
    assert_eq!(get(a, &url, &format!("Cookie: {cookie}\r\n")).status, 403);
    assert_eq!(post(a, &url, "{}", &bearer).status, 405);
    assert_eq!(send(a, "GET", &url, "{}", &bearer).status, 400);
    for query in [
        "from_height=1",
        "limit=1&limit=2",
        "from_height=0&limit=1",
        "from_height=1&limit=0",
        "from_height=1&limit=17",
        "from_height=1&limit=-1",
        "from_height=1&limit=2&at=head",
        "from_height=18446744073709551615&limit=2",
    ] {
        assert_eq!(get(a, &format!("{path}?{query}"), &bearer).status, 400, "{query}");
    }
    assert!(rec.calls().is_empty());
    let r = get(a, &url, &bearer);
    assert_eq!(r.status, 200);
    assert!(r.headers.contains("Cache-Control: no-store"));
    let b: EvidenceBlocks = serde_json::from_str(&r.body).unwrap();
    assert_eq!(b.blocks, ["0x01"]);
    assert_eq!(b.tip_root, ID);
    assert_eq!(get(a, &format!("{path}?from_height=2&limit=1"), &bearer).status, 503);
    assert_eq!(rec.calls(), ["blocks 1 16", "blocks 2 1"]);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn selected_state_needs_a_private_read_and_exact_pins() {
    let (h, dir) = serve("evidence-state", false);
    let a = h.local_addr;
    let path = "/api/v1/chain/evidence-state";
    let url = format!("{path}?height=4&root={ID}");
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let (cookie, csrf) = login(&h);
    assert_eq!(get(a, &url, "").status, 401);
    assert_eq!(get(a, &url, &format!("Cookie: {cookie}\r\n")).status, 403);
    assert_eq!(post(a, &url, "{}", &bearer).status, 405);
    assert_eq!(send(a, "GET", &url, "{}", &bearer).status, 400);
    assert_eq!(get(a, &format!("{path}?height=4"), &bearer).status, 400);
    assert_eq!(get(a, &format!("{path}?root={ID}"), &bearer).status, 400);
    for extra in [
        "at=head",
        "root=bad",
        "height=4",
        "day=1&day=2",
        "day=+2",
        "key=0x0c1a&key=0x0C1A",
        "day=1&key=0x0101&key=0x0102&key=0x0103&key=0x0104",
    ] {
        assert_eq!(get(a, &format!("{url}&{extra}"), &bearer).status, 400, "{extra}");
    }
    assert!(rec.calls().is_empty());
    for auth in [&bearer, &format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n")] {
        let r = get(a, &url, auth);
        assert_eq!(r.status, 200);
        assert!(r.headers.contains("Cache-Control: no-store"));
        let s: EvidenceState = serde_json::from_str(&r.body).unwrap();
        assert_eq!(s.root, ID);
        for (height, status) in [(1, 410), (2, 404), (3, 503)] {
            let request = format!("{path}?height={height}&root={ID}&key=0x0C1a&day=3");
            assert_eq!(get(a, &request, auth).status, status);
        }
    }
    assert_eq!(
        rec.calls(),
        [
            "state 4 None ",
            "state 1 Some(3) 0x0c1a,0x0c1700000003",
            "state 2 Some(3) 0x0c1a,0x0c1700000003",
            "state 3 Some(3) 0x0c1a,0x0c1700000003"
        ]
        .repeat(2)
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn with_no_chain_a_caller_with_the_right_gets_404() {
    let (h, dir) = serve("none", false);
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    for path in [
        "/api/v1/chain",
        "/api/v1/awards",
        "/api/v1/transfers",
        &format!("/api/v1/address/{A}"),
        "/api/v1/chain/id/ops",
        &format!("/api/v1/chain/id/identities/by-wallet/{A}"),
    ] {
        assert_eq!(get(a, path, "").status, 404, "{path}");
    }
    assert_eq!(post(a, "/api/v1/chain/id/draft", "{}", &bearer).status, 404);
    let draft = format!(r#"{{"to":"{A}","amount":"1"}}"#);
    assert_eq!(post(a, "/api/v1/transfers/draft", &draft, &bearer).status, 404);
    // The right comes first: nobody gets 401, not 404.
    assert_eq!(post(a, "/api/v1/transfers/draft", &draft, "Content-Type: application/json\r\n").status, 401);
    assert_eq!(get(a, "/api/v1/status", "").status, 200, "the daily routes are unchanged");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_grant_page_serves_no_chain() {
    let fake = Arc::new(FakeNode::new(Scenario::Window));
    let h = start_sign_page("127.0.0.1:0".parse().unwrap(), fake).unwrap();
    assert!(h.set_chain(Arc::new(Recorder::default())));
    assert_eq!(get(h.local_addr, "/api/v1/chain", "").status, 404);
}

#[test]
fn on_a_lan_bind_reads_need_a_session() {
    let (h, dir) = serve("lan", true);
    h.set_chain(Arc::new(Recorder::default()));
    let a: SocketAddr = format!("127.0.0.1:{}", h.local_addr.port()).parse().unwrap();
    assert_eq!(get(a, "/api/v1/chain", "").status, 401);
    let (cookie, _) = login(&h);
    assert_eq!(get(a, "/api/v1/chain", &format!("Cookie: {cookie}\r\n")).status, 200);
    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    assert_eq!(get(a, &format!("/api/v1/chain/evidence-state?height=4&root={ID}"), &bearer).status, 404);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn reads_reach_their_calls_with_checked_queries() {
    let (h, dir) = serve("reads", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    assert!(!h.set_chain(rec.clone()), "a chain is handed over once");
    let a = h.local_addr;

    let r = get(a, "/api/v1/chain", "");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&r.body).unwrap()["rule_version"], 1);
    assert_eq!(get(a, "/api/v1/awards", "").status, 404);
    // Days: a range of at most 64, from at or before to.
    assert_eq!(get(a, "/api/v1/awards/days?from=3&to=66", "").status, 200);
    assert_eq!(get(a, "/api/v1/awards/days", "").status, 200);
    for bad in ["from=x", "from=3&to=67", "from=9&to=8"] {
        assert_eq!(get(a, &format!("/api/v1/awards/days?{bad}"), "").status, 400, "{bad}");
    }
    // The network's days: a range of days, its limit 1 to 64; a day's keys
    // after a rank, 1 to 1,000; its blocks after a slot, 1 to 240. The
    // Recorder answers 404, as for a day off the chain.
    for (q, status) in [
        ("days", 404),
        ("days?from=3&to=900&limit=64", 404),
        ("days?limit=0", 400),
        ("days?limit=65", 400),
        ("days?from=9&to=8", 400),
        ("days?to=x", 400),
        ("day/20777", 404),
        ("day/20777?after=250&limit=1000", 404),
        ("day/20777?limit=1001", 400),
        ("day/20777?after=-1", 400),
        ("day/x", 400),
        ("day/+20777", 400),
        ("day/20777/blocks", 404),
        ("day/20777/blocks?after_slot=1234&limit=240", 404),
        ("day/20777/blocks?limit=241", 400),
        ("day/20777/blocks?after_slot=x", 400),
        ("day/20777/blocks?proposer=0xA0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0", 404),
        ("day/20777/blocks?proposer=0x12", 400),
    ] {
        assert_eq!(get(a, &format!("/api/v1/awards/network/{q}"), "").status, status, "{q}");
    }
    // Transfers: limit 1 to 100, before an ID.
    for (q, status) in
        [("", 200), ("?limit=1", 200), ("?limit=100", 200), ("?limit=0", 400), ("?limit=101", 400), ("?limit=x", 400)]
    {
        assert_eq!(get(a, &format!("/api/v1/transfers{q}"), "").status, status, "{q}");
    }
    assert_eq!(
        get(a, &format!("/api/v1/transfers?before={}", ID.to_uppercase().replacen("0X", "0x", 1)), "").status,
        200
    );
    assert_eq!(get(a, "/api/v1/transfers?before=0x12", "").status, 400);
    assert_eq!(get(a, &format!("/api/v1/transfers/{GONE}"), "").status, 404);
    assert_eq!(get(a, &format!("/api/v1/transfers/{ID}"), "").status, 400);
    assert_eq!(get(a, "/api/v1/transfers/0xshort", "").status, 400);
    assert_eq!(get(a, "/api/v1/transfers/draft", "").status, 405);
    // An address in either case reaches the call in lower case; a path
    // with more in it does not.
    assert_eq!(get(a, &format!("/api/v1/address/0x{}", "A0".repeat(20)), "").status, 200);
    assert_eq!(get(a, &format!("/api/v1/address/{A}%2Fx"), "").status, 400);
    let me = get(a, "/api/v1/chain/me", "");
    assert_eq!(me.status, 200);
    assert!(me.body.contains("\"wallet\":null"), "{}", me.body);
    assert_eq!(get(a, &format!("/api/v1/chain/authorization?wallet={A}"), "").status, 404);
    assert_eq!(get(a, "/api/v1/chain/authorization", "").status, 400);
    assert_eq!(get(a, "/api/v1/chain/authorization?wallet=0x12", "").status, 400);
    assert_eq!(get(a, "/api/v1/chain/nothing", "").status, 404);
    // The TDH days on the chain: one read, no query.
    let days = get(a, "/api/v1/chain/days", "");
    assert_eq!(days.status, 200, "{}", days.body);
    let v: serde_json::Value = serde_json::from_str(&days.body).unwrap();
    assert_eq!((v["active"].clone(), v["agree_from_day"].clone()), (false.into(), 20_781.into()));
    // The chain's roster of today, else of the head's day (rc.26): one
    // read, no query.
    let roster = get(a, "/api/v1/chain/roster", "");
    assert_eq!(roster.status, 200, "{}", roster.body);
    let v: serde_json::Value = serde_json::from_str(&roster.body).unwrap();
    assert_eq!((v["validators"].clone(), v["keys"][0]["weight"].clone()), (1.into(), "100".into()));

    assert_eq!(
        rec.calls(),
        vec![
            "chain".to_string(),
            "awards".into(),
            "award_days Some(3) Some(66)".into(),
            "award_days None None".into(),
            "network_days None None 30".into(),
            "network_days Some(3) Some(900) 64".into(),
            "network_day 20777 0 250".into(),
            "network_day 20777 250 1000".into(),
            "network_blocks 20777 None 60".into(),
            "network_blocks 20777 Some(1234) 240".into(),
            format!("network_blocks 20777 None 60 {A}"),
            "transfers None 20".into(),
            "transfers None 1".into(),
            "transfers None 100".into(),
            format!("transfers Some(\"{ID}\") 20"),
            format!("transfer {GONE}"),
            format!("transfer {ID}"),
            format!("address {A}"),
            "me".into(),
            format!("authorization {A}"),
            "chain_days".into(),
            "roster".into(),
        ]
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The explorer's routes: a search's text trimmed and at most 200
/// characters; a block by its digits or its root; a transaction's and an
/// account's IDs checked and passed on in lower case; an account's
/// transfers, and all its transactions, paged as `/transfers` is.
#[test]
fn explorer_reads_reach_their_calls_with_checked_paths() {
    let (h, dir) = serve("explorer", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let a = h.local_addr;
    let upper = |s: &str| s.to_uppercase().replacen("0X", "0x", 1);
    let identity = ID;
    for (path, status) in [
        ("/api/v1/chain/find?q=+58431+".to_string(), 200),
        ("/api/v1/chain/find?q=0x5eed".to_string(), 200),
        ("/api/v1/chain/find?q=%20".to_string(), 400),
        ("/api/v1/chain/find".to_string(), 400),
        (format!("/api/v1/chain/find?q={}", "a".repeat(201)), 400),
        ("/api/v1/chain/block/58431".to_string(), 404),
        (format!("/api/v1/chain/block/{}", upper(ID)), 404),
        ("/api/v1/chain/block/58,431".to_string(), 400),
        ("/api/v1/chain/block/-1".to_string(), 400),
        ("/api/v1/chain/block/99999999999999999999".to_string(), 400),
        ("/api/v1/chain/block/0x12".to_string(), 400),
        (format!("/api/v1/chain/tx/{}", upper(GONE)), 404),
        ("/api/v1/chain/tx/0x12".to_string(), 400),
        (format!("/api/v1/chain/account/{}", upper(A)), 503),
        (format!("/api/v1/chain/account/{identity}"), 503),
        ("/api/v1/chain/account/0x12".to_string(), 400),
        (format!("/api/v1/chain/account/{A}/transfers"), 200),
        (format!("/api/v1/chain/account/{A}/transfers?before={ID}&limit=100"), 200),
        (format!("/api/v1/chain/account/{A}/transfers?limit=0"), 400),
        (format!("/api/v1/chain/account/{A}/transfers?before=0x12"), 400),
        (format!("/api/v1/chain/account/{}/txs", upper(identity)), 200),
        (format!("/api/v1/chain/account/{A}/txs?before={ID}&limit=5"), 200),
        (format!("/api/v1/chain/account/{A}/txs?limit=101"), 400),
        (format!("/api/v1/chain/account/{A}/txs?before=0x12"), 400),
        ("/api/v1/chain/account/0x12/txs".to_string(), 400),
        (format!("/api/v1/chain/account/{A}/other"), 400),
        ("/api/v1/chain/blocks".to_string(), 404),
    ] {
        assert_eq!(get(a, &path, "").status, status, "{path}");
    }
    assert_eq!(
        rec.calls(),
        vec![
            "find 58431".to_string(),
            "find 0x5eed".into(),
            "block Height(58431)".into(),
            format!("block Root(\"{ID}\")"),
            format!("tx {GONE}"),
            format!("account {A}"),
            format!("account {identity}"),
            format!("account_transfers {A} None 20"),
            format!("account_transfers {A} Some(\"{ID}\") 100"),
            format!("account_txs {identity} None 20"),
            format!("account_txs {A} Some(\"{ID}\") 5"),
        ]
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn writes_need_the_admin_check_and_json() {
    let (h, dir) = serve("writes", false);
    let rec = Arc::new(Recorder::default());
    h.set_chain(rec.clone());
    let a = h.local_addr;
    let body = format!(r#"{{"to":"{}","amount":"25"}}"#, A.to_uppercase().replacen("0X", "0x", 1));
    let json = "Content-Type: application/json\r\n";
    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());

    // Nobody, a wrong token, a session without CSRF or with another Origin:
    // refused before any call.
    assert_eq!(post(a, "/api/v1/transfers/draft", &body, json).status, 401);
    assert_eq!(post(a, "/api/v1/transfers/draft", &body, &format!("{json}Authorization: Bearer nope\r\n")).status, 401);
    let (cookie, csrf) = login(&h);
    let c = format!("Cookie: {cookie}\r\n");
    let origin = format!("Origin: http://127.0.0.1:{}\r\n", a.port());
    let t = format!("X-CSRF-Token: {csrf}\r\n");
    assert_eq!(post(a, "/api/v1/transfers/draft", &body, &format!("{json}{c}{origin}")).status, 403, "no CSRF");
    assert_eq!(
        post(a, "/api/v1/transfers/draft", &body, &format!("{json}{c}{t}Origin: http://evil.example\r\n")).status,
        403
    );
    // Another method, not JSON, not the expected JSON, a bad address.
    assert_eq!(send(a, "PUT", "/api/v1/transfers/draft", &body, &format!("{bearer}{json}")).status, 405);
    assert_eq!(post(a, "/api/v1/transfers/draft", &body, &bearer).status, 415);
    assert_eq!(
        post(a, "/api/v1/transfers/draft", &format!(r#"{{"to":"{A}","amount":25}}"#), &format!("{bearer}{json}"))
            .status,
        400
    );
    assert_eq!(
        post(a, "/api/v1/transfers/draft", r#"{"to":"0x12","amount":"1"}"#, &format!("{bearer}{json}")).status,
        400
    );
    assert!(rec.calls().is_empty(), "{:?}", rec.calls());

    // The session with CSRF and Origin may write, as the bearer may.
    let ok = post(a, "/api/v1/transfers/draft", &body, &format!("{json}{c}{t}{origin}"));
    assert_eq!(ok.status, 200, "{}", ok.body);
    let refused = post(
        a,
        "/api/v1/transfers/draft",
        &format!(r#"{{"to":"{REFUSED}","amount":"1"}}"#),
        &format!("{bearer}{json}"),
    );
    assert_eq!(refused.status, 409);
    assert_eq!(serde_json::from_str::<Refusal>(&refused.body).unwrap(), refusal());
    let busy =
        post(a, "/api/v1/transfers/draft", &format!(r#"{{"to":"{BUSY}","amount":"1"}}"#), &format!("{bearer}{json}"));
    assert_eq!(busy.status, 503);
    let signed = r#"{"draft_id":"d-1","signature":"0x00"}"#;
    assert_eq!(post(a, "/api/v1/transfers", signed, &format!("{bearer}{json}")).status, 200);
    assert_eq!(
        post(a, "/api/v1/chain/authorization/draft", &format!(r#"{{"wallet":"{A}"}}"#), &format!("{bearer}{json}"))
            .status,
        409
    );
    assert_eq!(
        post(a, "/api/v1/chain/authorization/draft", r#"{"wallet":"0x12"}"#, &format!("{bearer}{json}")).status,
        400
    );
    assert_eq!(post(a, "/api/v1/chain/authorization", signed, &format!("{bearer}{json}")).status, 200);
    assert_eq!(post(a, "/api/v1/chain", "{}", &format!("{bearer}{json}")).status, 405);

    assert_eq!(
        rec.calls(),
        vec![
            format!("draft_transfer {A} 25"),
            format!("draft_transfer {REFUSED} 1"),
            format!("draft_transfer {BUSY} 1"),
            "submit_transfer d-1".into(),
            format!("draft_authorization {A}"),
            "submit_authorization d-1".into(),
        ]
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The document routes: a read only by the node's own app, the CLI's token
/// or the page's own session with its CSRF token, so no other page or
/// program on this computer reads a statement's words; a write or a delete
/// only behind the admin check, the token or the session with its CSRF
/// token and Origin, so none stores or erases a document; a write's body
/// up to 3 MiB; DELETE for them alone.
#[test]
fn doc_routes_take_only_the_nodes_own_writes() {
    let (h, dir) = serve("docs", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let a = h.local_addr;
    let json = "Content-Type: application/json\r\n";
    let bearer = format!("Authorization: Bearer {}\r\n{json}", h.admin_token());
    let doc = format!("/api/v1/chain/id/docs/{ID}");
    let (statement, profile) = ("/api/v1/chain/id/docs/statement", "/api/v1/chain/id/docs/profile");
    let body = r#"{"doc":"Zm9v"}"#;
    // A read with no right, on loopback too: 401, the store never asked.
    assert_eq!(get(a, &doc, "").status, 401);
    // A write or a delete with no right: 401, and the store is never asked.
    assert_eq!(post(a, statement, body, json).status, 401);
    assert_eq!(send(a, "DELETE", &doc, "", "").status, 401);
    // A session without its CSRF token, or from another page: 403.
    let (cookie, csrf) = login(&h);
    let c = format!("Cookie: {cookie}\r\n{json}");
    assert_eq!(post(a, profile, body, &c).status, 403);
    assert_eq!(get(a, &doc, &c).status, 403, "a read without the session's CSRF token");
    // A read with the page's session and its token (a GET has no Origin):
    // handed on, never cached.
    let r = get(a, &doc, &format!("{c}X-CSRF-Token: {csrf}\r\n"));
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.headers.contains("Cache-Control: no-store"), "{}", r.headers);
    let other = format!("{c}X-CSRF-Token: {csrf}\r\nOrigin: http://other.example\r\n");
    assert_eq!(post(a, profile, body, &other).status, 403);
    assert_eq!(send(a, "DELETE", &doc, "", &other).status, 403);
    // The page's own session, and the CLI's token.
    let own = format!("{c}X-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", a.port());
    assert_eq!(post(a, profile, body, &own).status, 200);
    assert_eq!(send(a, "DELETE", &doc, "", &own).status, 200);
    assert_eq!(post(a, statement, body, &bearer).status, 200);
    assert_eq!(get(a, &doc, &bearer).status, 200, "the CLI's token reads too");
    // JSON only.
    let text = format!("Authorization: Bearer {}\r\nContent-Type: text/plain\r\n", h.admin_token());
    assert_eq!(post(a, statement, body, &text).status, 415);
    // A body past 64 KiB is read whole for a document write; past 3 MiB,
    // 413 before it is read.
    let big = format!(r#"{{"doc":"{}"}}"#, "A".repeat(2 * 1024 * 1024));
    assert_eq!(post(a, profile, &big, &bearer).status, 200);
    let over = format!(
        "POST {profile} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n{bearer}\r\n",
        a.port(),
        node_ui::http::MAX_DOC_BODY + 1
    );
    assert_eq!(raw(a, &over).status, 413);
    // DELETE is theirs alone; a document route of another method is 404.
    assert_eq!(send(a, "DELETE", "/api/v1/chain/id/draft", "", &bearer).status, 405);
    assert_eq!(send(a, "DELETE", "/api/v1/transfers", "", &bearer).status, 405);
    assert_eq!(get(a, statement, "").status, 404);
    assert_eq!(post(a, &doc, body, &bearer).status, 404);
    assert_eq!(
        rec.calls(),
        vec![
            format!("docs GET docs/{ID} 0"),
            format!("docs POST docs/profile {}", body.len()),
            format!("docs DELETE docs/{ID} 0"),
            format!("docs POST docs/statement {}", body.len()),
            format!("docs GET docs/{ID} 0"),
            format!("docs POST docs/profile {}", big.len()),
        ]
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The picture route: read with the read rule, as the page's `<img>` reads
/// it (no CSRF token), its type as the chain gives it, kept by the browser
/// for ten minutes; a refusal never cached; no other method. A document
/// read hands on its query, so the node reads the document the chain names
/// for that identity. Must fail: a picture route behind the document
/// reads' CSRF check, which no `<img>` passes.
#[test]
fn pictures_follow_the_read_rule_and_a_document_read_carries_its_query() {
    let (h, dir) = serve("media", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    let r = get(a, &format!("/api/v1/chain/id/media/{ID}"), "");
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.headers.contains("Content-Type: image/png"), "{}", r.headers);
    assert!(r.headers.contains("Cache-Control: private, max-age=600"), "{}", r.headers);
    assert!(r.headers.contains("X-Content-Type-Options: nosniff"), "{}", r.headers);
    let r = get(a, &format!("/api/v1/chain/id/media/{GONE}"), "");
    assert_eq!(r.status, 404);
    assert!(r.headers.contains("Cache-Control: no-store"), "{}", r.headers);
    assert!(r.headers.contains("Content-Type: application/json"), "{}", r.headers);
    assert_eq!(post(a, &format!("/api/v1/chain/id/media/{ID}"), "{}", &bearer).status, 404);
    assert_eq!(get(a, "/api/v1/chain/id/media/", "").status, 404);
    let r = get(a, &format!("/api/v1/chain/id/docs/{ID}?principal={GONE}"), &bearer);
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        rec.calls(),
        vec![format!("media {ID}"), format!("media {GONE}"), format!("docs GET docs/{ID} 0 principal={GONE}")]
    );
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The identity routes: API mode's reads a holder's screen and `validator
/// identity` use, forwarded with their query, answered with API mode's
/// status and body, never cached; the rest of API mode stays closed; the
/// two POSTs behind the admin check and JSON, as every chain write.
#[test]
fn identity_routes_forward_to_api_mode_and_only_these() {
    let (h, dir) = serve("identity", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());

    let r = get(a, &format!("/api/v1/chain/id/identities/by-wallet/{A}?at=head"), "");
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("\"ok\":true"), "{}", r.body);
    assert!(r.headers.contains("Cache-Control: no-store"), "{}", r.headers);
    assert!(r.headers.contains("Content-Type: application/json"), "{}", r.headers);
    let open = [
        format!("delegations/of-wallet/{A}?live=1"),
        format!("delegations/by-holder/{ID}"),
        format!("ratings/totals/{ID}"),
        format!("levels/{ID}"),
        "identities/by-handle/sample_holder".to_string(),
        "handles/sample_holder".into(),
        "membership".into(),
        format!("membership/wallets/{A}"),
        format!("wallets/{A}?at=head"),
        format!("wallets/{A}/keys"),
        format!("identities/{ID}/tdh?day=1"),
        format!("identities/{ID}/keys"),
        format!("wallets/{A}/validators?at=head"),
        format!("identities/{ID}/validators"),
        format!("identities/{ID}/groups"),
        // the days an identity's validator keys signed and missed
        format!("identities/{ID}/validators/days?from=20760&to=20800"),
        format!("wallets/{A}/validators/days"),
        "handle-rules?at=head".into(),
        "channel-rules?at=head".into(),
        "ops".into(),
        format!("tx/{ID}"),
        "status".into(),
        format!("sponsors/{ID}"),
        format!("sponsors/by-sponsor/{A}"),
        format!("escrows/for/{A}"),
        // rule version 9: signing rules and shared accounts
        format!("policy/{ID}?at=head"),
        format!("policy/by-member/{A}?at=head"),
        format!("shared/{ID}?at=head"),
        // rule version 10: a proposal, and a shared account's proposals
        format!("proposal/{ID}?at=head"),
        format!("shared/{ID}/proposals?at=head"),
        // what giving proxy TDH for one wave or decision checks
        "waves/import?at=head".into(),
        "waves/by-number/12?at=head".into(),
        format!("waves/{ID}?at=head"),
        format!("waves/rep/by-rater/{ID}?limit=500&at=head"),
        "decisions/by-number/40?at=head".into(),
        format!("decisions/{ID}?at=head"),
        // the Waves screen's results ready list (settle.js)
        "decisions/due?at=head".into(),
    ];
    for p in &open {
        assert_eq!(get(a, &format!("/api/v1/chain/id/{p}"), "").status, 200, "{p}");
    }
    // API mode's own refusal passes through unchanged.
    let gone = get(a, &format!("/api/v1/chain/id/identities/by-wallet/{GONE_WALLET}"), "");
    assert_eq!(gone.status, 404);
    assert!(gone.body.contains("\"not_found\""), "{}", gone.body);
    // The rest of API mode is not on the local API: no call reaches it.
    for p in [
        "feed?from=1",
        "feed/families",
        "proof/0x0115",
        "state/0x0115",
        "membership/wallets",
        "membership/days/20780",
        "membership/days/20780/wallets",
        "wallets",
        "wallets/0x00000000000000000000000000000000000000aa/x",
        "wallets/0x00000000000000000000000000000000000000aa/keys/x",
        "wallets/0x00000000000000000000000000000000000000aa/validators/x",
        "wallets/0x00000000000000000000000000000000000000aa/validators/days/x",
        "handle-rules/x",
        "channel-rules/x",
        "tdh",
        "identities//x",
        "draft",
        "nothing",
        "decisions",
        "decisions/upcoming",
        "decisions/0x0115/entries",
        "waves",
        "waves/0x0115/decisions",
        "entries",
        "votes",
        "polls",
    ] {
        let r = get(a, &format!("/api/v1/chain/id/{p}"), "");
        assert_eq!(r.status, 404, "{p}");
        assert!(r.body.contains("\"not_found\""), "{p}: {}", r.body);
    }
    // The two POSTs: behind the admin check and JSON, the body handed on.
    let draft = format!(r#"{{"opType":"IDENTITY_JOIN","signer":"{A}","body":{{"wallet":"{A}"}}}}"#);
    assert_eq!(post(a, "/api/v1/chain/id/draft", &draft, "Content-Type: application/json\r\n").status, 401);
    let text = format!("Authorization: Bearer {}\r\nContent-Type: text/plain\r\n", h.admin_token());
    assert_eq!(post(a, "/api/v1/chain/id/draft", &draft, &text).status, 415);
    assert_eq!(post(a, "/api/v1/chain/id/draft", &draft, &bearer).status, 200);
    let refused = post(a, "/api/v1/chain/id/submit", r#"{"signed":"0x00"}"#, &bearer);
    assert_eq!(refused.status, 422);
    assert!(refused.body.contains("IMPORT_RUNNING"), "{}", refused.body);
    // A signing request's description (rule version 9): a POST, behind the
    // admin check, its body handed on.
    let request = r#"{"unsigned":"0x01","signatures":[]}"#;
    assert_eq!(post(a, "/api/v1/chain/id/describe", request, "Content-Type: application/json\r\n").status, 401);
    assert_eq!(post(a, "/api/v1/chain/id/describe", request, &bearer).status, 200);
    assert_eq!(get(a, "/api/v1/chain/id/describe", "").status, 404, "describe is a POST");
    assert_eq!(post(a, "/api/v1/chain/id/identities", "{}", &bearer).status, 404);
    assert_eq!(post(a, "/api/v1/chain/id/feed", "{}", &bearer).status, 404);

    let mut want = vec![format!("identity GET identities/by-wallet/{A} [at=head] ")];
    for p in &open {
        let (route, q) = p.split_once('?').unwrap_or((p, ""));
        want.push(format!("identity GET {route} [{q}] "));
    }
    want.push(format!("identity GET identities/by-wallet/{GONE_WALLET} [] "));
    want.push(format!("identity POST draft [] {draft}"));
    want.push("identity POST submit [] {\"signed\":\"0x00\"}".to_string());
    want.push(format!("identity POST describe [] {request}"));
    assert_eq!(rec.calls(), want);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// A signed transfer of wallet `n`'s as `/chain/id/submit` takes it, and
/// its txId.
fn signed_transfer(n: u8) -> (String, String) {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let w = chain_tx::testing::Wallet::from_seed(&[n, 0x40]);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: [7; 32],
        amount: 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: chain_tx::hash::address_word(&[0x99; 20]),
        memo: [0; 32],
    });
    let header = TxHeader {
        rule_version: 9,
        key_type: 1,
        key_id: chain_tx::hash::address_word(&w.address()),
        nonce: u64::from(n),
        expires_at: u64::MAX,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let tx_id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&tx_id)];
    (format!(r#"{{"signed":"{}"}}"#, chain_tx::hash::hex(&tx.encode().unwrap())), chain_tx::hash::hex(&tx_id))
}

/// `/api/v1/chain/id/hold`: a signed transaction the node keeps and sends
/// through the submit route at its time, under the txId its bytes carry;
/// listed to a signed-in caller only; held and cancelled behind the admin
/// check; a cancel is final; the scheduler's send records the chain's
/// answer.
#[test]
fn a_held_transaction_waits_is_cancelled_or_sent_at_its_time() {
    let (h, dir) = serve("hold", false);
    let rec = Arc::new(Recorder::default());
    assert!(h.set_chain(rec.clone()));
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\nContent-Type: application/json\r\n", h.admin_token());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;

    // The list: not to a page that only reads, to a signed-in caller.
    assert_eq!(get(a, "/api/v1/chain/id/hold", "").status, 401);
    let list = get(a, "/api/v1/chain/id/hold", &bearer);
    assert_eq!(list.status, 200, "{}", list.body);
    assert!(list.body.contains("\"data\":[]"), "{}", list.body);
    let (one, one_id) = signed_transfer(1);
    let (two, two_id) = signed_transfer(2);
    let later = format!(r#"{{"submit":{one},"txId":"{one_id}","notBeforeMs":{}}}"#, now + 600_000);
    assert_eq!(post(a, "/api/v1/chain/id/hold", &later, "Content-Type: application/json\r\n").status, 401);
    let held = post(a, "/api/v1/chain/id/hold", &later, &bearer);
    assert_eq!(held.status, 200, "{}", held.body);
    assert!(held.body.contains("\"state\":\"waiting\""), "{}", held.body);
    assert!(held.body.contains(&one_id), "{}", held.body);
    assert_eq!(post(a, "/api/v1/chain/id/hold", &later, &bearer).status, 409, "held twice");
    // A label that isn't the transaction's own is refused.
    let lying = format!(r#"{{"submit":{two},"txId":"{one_id}","notBeforeMs":{}}}"#, now + 600_000);
    let r = post(a, "/api/v1/chain/id/hold", &lying, &bearer);
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body.contains("tx_id_mismatch") && r.body.contains(&two_id), "{}", r.body);
    for bad in [
        format!(r#"{{"submit":{one},"txId":"0x12","notBeforeMs":1}}"#),
        r#"{"submit":{"signed":"0x01"},"notBeforeMs":1}"#.to_string(),
        format!(r#"{{"submit":{{}},"txId":"{ID}","notBeforeMs":1,"x":1}}"#),
    ] {
        assert_eq!(post(a, "/api/v1/chain/id/hold", &bad, &bearer).status, 400, "{bad}");
    }
    // A cancel of a txId nothing holds leaves the held one waiting.
    let wrong = format!(r#"{{"txId":"{ID}"}}"#);
    assert_eq!(post(a, "/api/v1/chain/id/hold/cancel", &wrong, &bearer).status, 404);
    let cancel = format!(r#"{{"txId":"{one_id}"}}"#);
    let c = post(a, "/api/v1/chain/id/hold/cancel", &cancel, &bearer);
    assert_eq!(c.status, 200, "{}", c.body);
    assert!(c.body.contains("\"state\":\"cancelled\""), "{}", c.body);
    // A second cancel says so, never "not held".
    let again = post(a, "/api/v1/chain/id/hold/cancel", &cancel, &bearer);
    assert_eq!(again.status, 409, "{}", again.body);
    assert!(again.body.contains("already_cancelled"), "{}", again.body);
    assert_eq!(get(a, "/api/v1/chain/id/hold/cancel", "").status, 405);

    // Due now, with no label: the scheduler sends it through the submit
    // route within a beat or two, and keeps the chain's answer (the
    // recorder refuses every submit with IMPORT_RUNNING: final, not
    // retried).
    let due = format!(r#"{{"submit":{two},"notBeforeMs":{now}}}"#);
    let d = post(a, "/api/v1/chain/id/hold", &due, &bearer);
    assert_eq!(d.status, 200, "{}", d.body);
    assert!(d.body.contains(&two_id), "{}", d.body);
    let mut settled = String::new();
    for _ in 0..50 {
        let l = get(a, "/api/v1/chain/id/hold", &bearer);
        if l.body.contains("\"state\":\"refused\"") {
            settled = l.body;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(settled.contains("IMPORT_RUNNING"), "the answer is kept: {settled}");
    let submits: Vec<String> = rec.calls().into_iter().filter(|c| c.starts_with("identity POST submit")).collect();
    assert_eq!(submits, [format!("identity POST submit [] {two}")], "the cancelled one was never sent");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}
