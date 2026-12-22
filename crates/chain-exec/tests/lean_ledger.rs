//! Replays the Lean models' nonce and handle vectors (copies of the Lean
//! lane's `vectors/sm/ledger/nonce.json` and `handle.json` at the Lean
//! models' draft A (nonce, 236 cases) and draft B (handle, 186), format
//! `6529-ledger-vectors/1`, whose README
//! sits beside them in the Lean lane's tree) through this crate.
//! The copies live in this crate's `vectors/lean/`, not in the repository's
//! `vectors/sm/`, which holds only what this tree's Lean models write (CI
//! regenerates it and compares). Once the Lean lane's ledger models land
//! here, these tests read `vectors/sm/ledger/` and the copies go.
//!
//! Each transaction goes through chain-tx's `admit` and `check_window`
//! (steps 1-7), then `tx::execute` (steps 9 and 10). The vectors carry no
//! signatures: a transaction counts as signed by its keyId, so step 8 is
//! left out. A `stub` body, which stands for any operation but NONCE_SKIP,
//! is PROFILE_REPLACE (IDENTITY_CREATE when `create`, HANDLE_CLAIM when
//! `walletOnly`, PENDING_CLAIM of one credit pending to the signer when
//! `anyPrincipal`, CAPABILITY_REVOKE of another grant when its signer's
//! grant does not list it (`granted: false`), and a body that does not
//! decode when it has a `decodeCode`) for steps 1-9, and a stand-in
//! handler that returns its `handlerCode` through `tx::execute_with`. Its
//! other codes stand where the model puts them: `schemaCode` at step 6,
//! before the window; `authCode` at step 9's signer part, before the nonce;
//! `resolveCode` after signer resolution, where the tip rule
//! stands, so a refusal of ours before it is kept; and `postCode` at step
//! 9's checks after the nonce, the transaction inadmissible and its nonce
//! unused. 0x0213 names header field 15, and 0x1009 and 0x030B field 14
//! (draft C, 5.7's step 9).
//!
//! A SessionKey's `lanesUsed` is the case's, and KEY_START with
//! a `grantId` starts a session key of either key type, keeping its lanes,
//! and makes its grant ACTIVE; KEY_END ends an address both as a session
//! key and as a wallet, and revokes the key's grant.
//! CAPABILITY_REVOKE revokes an ACTIVE grant of the principal, and its
//! key's SessionKey while that names the grant; bindings stay. A GRANT_END
//! naming its grant with another key than the grant's deletes the grant
//! alone, as in the model; the chain's item names the grant
//! alone, and its queue holds no such pairing. A
//! HANDLE_COOLDOWN_END runs only for an item `QueueItem` holds that is due:
//! the replay loads the case's queued items into the chain's queue, runs
//! the named one and queues the rest again in their order, and compares
//! the queue's cooldown items as `QueueItem`.
//!
//! Skipped and counted: a case that gives one grant id two session keys,
//! since a Capability names one grantee (nonce `run/13`).
//!
//! A receipt's detail is compared where the model gives one: it gives
//! none for a refusal before the handler.
//!
//! What the replay adds to a case, since the Lean models leave it out:
//! - every principal a nonce case names is an ACTIVE identity, and its
//!   `NonceFloor` is `Principal.nonceFloor`;
//! - where a case gives no `Capability` family, every session key holds a
//!   live grant of PROFILE_REPLACE and RATING_SET, so step 9 finds it.
//!   Where it does, its grants are the case's, live from 0 on.
//!
//! `KEY_START` and `KEY_END` are the nonce model's stand-ins for a key
//! that starts or stops signing: the replay writes the AddressBinding or
//! an ACTIVE SessionKey, and deletes the binding or marks the SessionKey
//! REVOKED, as the model does, and leaves principal zero alone. Its
//! `EXPIRY_APPLY` of GRANT_END runs CHAIN-SPEC 5.8's item once the grant
//! the replay keeps for the key has ended.
//!
//! The handle model's 5.7 stand-ins: `PRINCIPAL_STATUS` sets a status
//! (an id with no record is left alone), `UNBIND` and `BIND` delete and
//! write an AddressBinding, and `MERGE_WORK` of stage 7 runs that one unit
//! of 5.7's MERGE_WORK for the principal merging away.
//!
//! The handle cases' TDH: `TdhWallet` is the current day's cluster map, held
//! as that day's wallet list (`HeldLists`, `walletTDH` as given and each
//! cluster's sum as its `identityTDH`) under the roots `TdhDay[N]` holds.
//! Their `TDH_DAILY_APPLY` applies the next day through `daily::apply`, its
//! change list computed from the two lists, and every wallet's TDH 0.
//!
//! The model names each new principal (`newPrincipalId`); the chain derives
//! it from the transaction's ID. The replay maps one to the other: a header
//! naming the model's id runs as ours, and every record read back names the
//! model's.
//!
//! A case is skipped, with its reason counted, when it needs what this
//! crate doesn't run, or that the model and the chain can't share: a fee
//! above zero, and an IDENTITY_CREATE whose named principal is zero,
//! already exists or is named twice, which the model refuses with 0x1003
//! and the chain can't reach. NAMESPACE_CLEANUP runs as CHAIN-SPEC 5.8's
//! item; the model leaves a session key's `lanesUsed` out, so the replay
//! sets it from the key's Nonce records.
//!
//! The models have no binding step (CHAIN-SPEC 5.7): the replay reads each
//! day they apply as the step's own, so it never lags.
//!
//! No difference is known. `SECP_ORDER`, a secp256k1 session
//! key whose SessionKey and grant both fail, 18 cases, is 0:
//! the model now checks the SessionKey first, as 1.4 does. It
//! stays counted. Any other difference fails the test; a kind found later
//! is named in `run_case` with its cases.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::tdh::{self, HeldLists, TdhLeaf};
use chain_exec::typed::{self, AddressBinding, Capability, Handle, LegacyId, Meta, Principal, Reservation, SessionKey};
use chain_exec::{items, nonce, tx, work, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::queue::Item;
use chain_state::records::{self, decode_key};
use chain_state::state::StateScan;
use chain_state::{Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_window, SCHEMA_SIGNED_TX, SCHEMA_VERSION};
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::header::{encode_signatures, SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::{code, GRANTEE_KEY};
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use serde_json::{json, Value as Json};

const NETWORK: B32 = [0x65; 32];
/// The time nonce cases run at; they carry none.
const NONCE_CASE_TIME: u64 = 1_800_000_000_000;

fn load(name: &str) -> Json {
    let path = format!("{}/vectors/lean/{name}", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["format"], "6529-ledger-vectors/1");
    assert_eq!(v["ruleVersion"], 1);
    v
}

// ------------------------------------------------------------- values

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn hex_bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(s(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    hex_bytes(v).try_into().unwrap()
}

fn addr(v: &Json) -> [u8; 20] {
    hex_bytes(v).try_into().unwrap()
}

fn u64_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| s(v).parse().unwrap())
}

fn hex(b: &[u8]) -> Json {
    Json::String(chain_tx::hash::hex(b))
}

fn dec(n: u64) -> Json {
    Json::String(n.to_string())
}

// ------------------------------------------------------------ the run

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nonce,
    Handle,
}

/// A grant id the case gives two session keys: the model takes each key's
/// grant as live, and a chain's Capability names one grantee.
const GRANT_TWO_KEYS: &str = "one grant id for two session keys (a Capability names one grantee)";

/// Step 9's codes after the tip rule (draft C, 5.7's parts 4 to 7): the
/// nonce, the claim's items and an award claim's amount and credits, fee
/// coverage and the daily allowance, the work bound and the block budget.
const AFTER_TIP: [u16; 8] = [
    codes::NONCE,
    codes::NOT_PENDING_RECIPIENT,
    codes::INSUFFICIENT_BALANCE,
    codes::CLAIM_CREDITS_EXCEEDED,
    codes::FEE_UNCOVERED,
    codes::FEE_ALLOWANCE_SPENT,
    codes::WORK_EXHAUSTED,
    codes::BLOCK_WORK_FULL,
];

/// A known difference, the spec lane's to settle: a secp256k1 session
/// key (keyType 1 with an `authRef`) whose SessionKey and grant both fail.
/// This crate checks its SessionKey first (0x0206), as 1.4 orders an
/// Ed25519 key's (draft C, step 8's 0x0206, then step 9's 0x0207); the
/// model checks its grant first (0x0207, 0x0208), after P40 §2.4. draft C's
/// 1.3 row 5 says only that signer resolution checks the grant. Both
/// refuse.
const SECP_ORDER: &str = "a secp256k1 session key's grant checked before its SessionKey";

/// Why a case is skipped, if it is.
fn skip_reason(case: &Json) -> Option<&'static str> {
    let mut grants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let pre_keys = case["pre"].get("SessionKey").and_then(Json::as_array).cloned().unwrap_or_default();
    let started =
        case["ops"].as_array().unwrap().iter().filter(|o| o["body"]["type"] == "KEY_START").map(|o| o["body"].clone());
    for k in pre_keys.into_iter().chain(started) {
        if let Some(g) = k.get("grantId").and_then(Json::as_str) {
            grants.entry(g.to_string()).or_default().insert(s(&k["keyId"]).to_string());
        }
    }
    if grants.values().any(|ks| ks.len() > 1) {
        return Some(GRANT_TWO_KEYS);
    }
    let fee = |b: &Json| b.get("baseFee").is_some_and(|f| f != "0");
    if fee(&case["block"]) {
        return Some("a base fee above zero (fees)");
    }
    let mut new_ids: BTreeSet<B32> = BTreeSet::new();
    for op in case["ops"].as_array().unwrap() {
        if op.get("block").is_some_and(fee) {
            return Some("a base fee above zero (fees)");
        }
        match s(&op["op"]) {
            "tx" => {
                if op["header"]["tipPerRU"] != "0" {
                    return Some("a tip above zero (fees)");
                }
                match s(&op["body"]["type"]) {
                    "stub" | "NONCE_SKIP" | "HANDLE_CLAIM" => {}
                    "IDENTITY_CREATE" => {
                        let named = b32(&op["newPrincipalId"]);
                        let exists = case["pre"]["Principal"]
                            .as_array()
                            .is_some_and(|ps| ps.iter().any(|r| b32(&r["principal"]) == named));
                        if named == ZERO32 || exists || !new_ids.insert(named) {
                            return Some("a new principal the model names zero, existing or twice (0x1003)");
                        }
                    }
                    _ => return Some("an operation without a handler here"),
                }
            }
            "system" => match (s(&op["body"]["type"]), op["body"]["item"].as_str()) {
                ("KEY_START" | "KEY_END" | "CAPABILITY_REVOKE", _) => {}
                ("EXPIRY_APPLY", Some("HANDLE_COOLDOWN_END" | "NAMESPACE_CLEANUP" | "GRANT_END")) => {}
                ("TDH_DAILY_APPLY" | "PRINCIPAL_STATUS" | "UNBIND" | "BIND", _) => {}
                ("MERGE_WORK", _) if op["body"]["stage"] == 7 => {}
                _ => return Some("a system body without an effect here"),
            },
            "clock" => {}
            _ => return Some("an op kind without a runner here"),
        }
    }
    None
}

/// The model's grant status, P31's Capability's since draft A: 2 ACTIVE,
/// 4 REVOKED. It writes no other, and 1, OFFERED, is refused.
fn grant_status(model: u64) -> u8 {
    match u8::try_from(model) {
        Ok(s @ (Capability::ACTIVE | Capability::REVOKED)) => s,
        _ => panic!("a grant status the replay doesn't take: {model}"),
    }
}

fn model_grant_status(chain: u8) -> u64 {
    match chain {
        Capability::ACTIVE | Capability::REVOKED => u64::from(chain),
        other => panic!("a grant status the model doesn't write: {other}"),
    }
}

struct Run {
    kind: Kind,
    state: State,
    time: u64,
    height: u64,
    rules: Rules,
    params: Params,
    /// The TDH day lists the replay holds.
    tdh: HeldLists,
    /// Each principal IDENTITY_CREATE made: (ours, the model's).
    alias: Vec<(B32, B32)>,
}

/// A receipt as the vectors write it, without `txIndex`; its detail is
/// compared only where the model gives one.
fn receipt(status: &str, code: u16, detail: u32) -> Json {
    json!({"status": status, "code": code, "detail": detail, "feeCharged": "0"})
}

/// The credit an `anyPrincipal` stub claims, pending to its signer.
fn any_principal_credit() -> B32 {
    chain_tx::hash::keccak256(b"P61 lean replay credit")
}

impl Run {
    fn new(kind: Kind, case: &Json) -> Run {
        let time = match kind {
            Kind::Nonce => NONCE_CASE_TIME,
            Kind::Handle => u64_of(&case["pre"]["Meta"]["timeMs"]),
        };
        let height = case["block"].get("height").map_or(1, u64_of);
        let mut r = Run {
            kind,
            state: State::new(),
            time,
            height,
            rules: Rules::with_later_ops(NETWORK),
            params: Params::with_later_ops(),
            tdh: HeldLists::new(),
            alias: Vec::new(),
        };
        r.load(&case["pre"], &case["ops"]);
        r
    }

    fn put<R: typed::Record>(&mut self, key: &[u8], v: &R) {
        typed::put(&mut self.state, key, v).unwrap();
    }

    fn principal(&self, p: &B32) -> Principal {
        typed::get::<Principal, _>(&self.state, &keys::principal(p)).unwrap()
    }

    /// An ACTIVE identity for a nonce case's principal, unless it has one.
    fn ensure_principal(&mut self, p: &B32) {
        if *p != ZERO32 && !records::exists(&self.state, &keys::principal(p)).unwrap() {
            self.put(&keys::principal(p), &Principal { kind: 1, status: 1, ..Principal::default() });
        }
    }

    /// A live grant of PROFILE_REPLACE and RATING_SET for a session key.
    fn ensure_grant(&mut self, p: &B32, key_id: &B32, grant_id: &B32) {
        let gk = keys::capability(grant_id);
        if records::exists(&self.state, &gk).unwrap() {
            let g = typed::get::<Capability, _>(&self.state, &gk).unwrap();
            assert_eq!((g.grantor, g.grantee), (*p, *key_id), "one grant id for two keys");
            return;
        }
        let g = Capability {
            version: 1,
            grantor: *p,
            grantee_kind: GRANTEE_KEY,
            grantee: *key_id,
            ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
            not_before: 0,
            expires_at: u64::MAX,
            accept_mode: 1,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        self.put(&gk, &g);
    }

    fn put_session_key(&mut self, p: &B32, key_id: &B32, key_type: u8, status: u8, grant_id: &B32, grants_given: bool) {
        let k = SessionKey { key_type, grant_id: *grant_id, status, ..SessionKey::default() };
        self.put(&keys::session_key(p, key_id), &k);
        // draft B gives each grant (`Capability`); a model that leaves the
        // family out has a live grant behind every key.
        if !grants_given {
            self.ensure_grant(p, key_id, grant_id);
        }
        // The principal's counts hold the grant and an ACTIVE key, so a
        // GRANT_END that ends them finds them counted.
        if records::exists(&self.state, &keys::principal(p)).unwrap() {
            let pr = self.principal(p);
            let keys_now = pr.session_keys + u16::from(status == SessionKey::ACTIVE);
            self.put(&keys::principal(p), &Principal { grants: pr.grants + 1, session_keys: keys_now, ..pr });
        }
    }

    fn load(&mut self, pre: &Json, ops: &Json) {
        let list = |name: &str| pre.get(name).and_then(Json::as_array).cloned().unwrap_or_default();
        for r in list("Principal") {
            let p = Principal {
                kind: 1,
                status: u64_of(&r["status"]) as u8,
                handle: s(&r["handle"]).to_string(),
                ..Principal::default()
            };
            self.put(&keys::principal(&b32(&r["principal"])), &p);
        }
        if self.kind == Kind::Nonce {
            // Every principal the case names is an identity.
            let mut named: BTreeSet<B32> = BTreeSet::new();
            for r in list("Nonce").iter().chain(&list("NonceFloor")).chain(&list("SessionKey")) {
                named.insert(b32(&r["principal"]));
            }
            for r in list("AddressBinding") {
                named.insert(b32(&r["principalId"]));
            }
            for op in ops.as_array().unwrap() {
                let p = if op["op"] == "tx" { &op["header"]["principal"] } else { &op["body"]["principal"] };
                if p.is_string() {
                    named.insert(b32(p));
                }
            }
            for p in &named {
                self.ensure_principal(p);
            }
        }
        for r in list("NonceFloor") {
            let p = b32(&r["principal"]);
            let pr = Principal { nonce_floor: u64_of(&r["floor"]), ..self.principal(&p) };
            self.put(&keys::principal(&p), &pr);
        }
        for r in list("AddressBinding") {
            let b = AddressBinding {
                principal_id: b32(&r["principalId"]),
                via: AddressBinding::ANCHOR,
                ..Default::default()
            };
            self.put(&keys::address_binding(&addr(&r["address"])), &b);
        }
        // draft B: the grants as the model gives them. A key whose grant is
        // not among them has no live grant: step 9's 0x0207 (draft C, 1.4).
        let grants_given = pre.get("Capability").is_some();
        for r in list("Capability") {
            let g = Capability {
                version: 1,
                grantor: b32(&r["grantor"]),
                grantee_kind: u64_of(&r["granteeKind"]) as u8,
                grantee: b32(&r["grantee"]),
                ops: r["ops"].as_array().unwrap().iter().map(|o| u64_of(o) as u16).collect(),
                not_before: 0,
                expires_at: u64::MAX,
                accept_mode: 1,
                status: grant_status(u64_of(&r["status"])),
                ..Capability::default()
            };
            assert!(r["budgets"].as_array().unwrap().is_empty(), "a grant budget the replay doesn't load");
            self.put(&keys::capability(&b32(&r["grantId"])), &g);
        }
        for r in list("SessionKey") {
            let (p, k, g) = (b32(&r["principal"]), b32(&r["keyId"]), b32(&r["grantId"]));
            self.put_session_key(&p, &k, u64_of(&r["keyType"]) as u8, u64_of(&r["status"]) as u8, &g, grants_given);
            if let Some(l) = r.get("lanesUsed") {
                let sk = keys::session_key(&p, &k);
                let key = typed::get::<SessionKey, _>(&self.state, &sk).unwrap();
                self.put(&sk, &SessionKey { lanes_used: u64_of(l) as u16, ..key });
            }
        }
        for r in list("Nonce") {
            let (p, id, lane) = (b32(&r["principal"]), b32(&r["keyId"]), u64_of(&r["lane"]) as u32);
            self.put(&keys::nonce(&p, &id, lane), &typed::Nonce { next: u64_of(&r["next"]) });
            // A model that leaves `lanesUsed` out: a session key's lanes
            // are those of its Nonce records. draft D gives it, and a lane
            // the address wrote before its SessionKey existed is not one.
            let sk = keys::session_key(&p, &id);
            let given = list("SessionKey")
                .iter()
                .any(|r| (b32(&r["principal"]), b32(&r["keyId"])) == (p, id) && r.get("lanesUsed").is_some());
            if !given && records::exists(&self.state, &sk).unwrap() {
                let k = typed::get::<SessionKey, _>(&self.state, &sk).unwrap();
                self.put(&sk, &SessionKey { lanes_used: k.lanes_used | (1 << lane), ..k });
            }
        }
        for r in list("LegacyId") {
            let reservation = (!r["reservation"].is_null()).then(|| {
                let v = &r["reservation"];
                Reservation {
                    handle: s(&v["handle"]).to_string(),
                    wallets: v["wallets"].as_array().unwrap().iter().map(addr).collect(),
                    cid: b32(&v["cid"]),
                    reserved_until: u64_of(&v["reservedUntil"]),
                }
            });
            let uuid: [u8; 16] = hex_bytes(&r["legacyId"]).try_into().unwrap();
            let l = LegacyId { object_id: b32(&r["objectId"]), reservation };
            self.put(&keys::legacy_id(LegacyId::PROFILE, &uuid), &l);
        }
        if let Some(meta) = pre.get("Meta") {
            let n = u64_of(&meta["tdhCycleCurrent"]) as u32;
            let leaves: Vec<TdhLeaf> = list("TdhWallet")
                .iter()
                .map(|w| TdhLeaf {
                    wallet: addr(&w["address"]),
                    cid: b32(&w["cid"]),
                    identity_tdh: 0,
                    wallet_tdh: u64_of(&w["walletTDH"]),
                    wallet_count: 0,
                })
                .collect();
            self.hold_day(n, leaves, None);
        }
        // draft D: the HANDLE_COOLDOWN_END items queued and not yet run.
        for r in list("QueueItem") {
            assert_eq!(s(&r["kind"]), "HANDLE_COOLDOWN_END");
            let it = items::cooldown_end(s(&r["handle"]), u64_of(&r["dueTime"]));
            chain_state::queue::add(&mut self.state, chain_state::queue::EXPIRY, self.time, it).unwrap();
        }
        for r in list("Handle") {
            let h = Handle {
                principal_id: b32(&r["principalId"]),
                status: u64_of(&r["status"]) as u8,
                since: u64_of(&r["since"]),
                reserved_until: u64_of(&r["reservedUntil"]),
            };
            self.put(&keys::handle(s(&r["handle"])), &h);
        }
    }

    /// Holds day `n`'s list, filling each leaf's `walletCount` and
    /// `identityTDH` from its cluster, and writes `TdhDay[n]` and Meta, or
    /// applies it through TDH_DAILY_APPLY when `apply` names the day before.
    fn hold_day(&mut self, n: u32, mut leaves: Vec<TdhLeaf>, prev: Option<u32>) {
        leaves.sort_by_key(|l| l.wallet);
        let by_cid = |cid: &B32| leaves.iter().filter(|l| l.cid == *cid).copied().collect::<Vec<_>>();
        let filled: Vec<TdhLeaf> = leaves
            .iter()
            .map(|l| {
                let c = by_cid(&l.cid);
                TdhLeaf { wallet_count: c.len() as u8, identity_tdh: c.iter().map(|x| x.wallet_tdh).sum(), ..*l }
            })
            .collect();
        let before = prev.and_then(|d| self.tdh.leaves(d)).map(<[TdhLeaf]>::to_vec).unwrap_or_default();
        let changes = if prev.is_some_and(|d| d != 0) { tdh::changes(&before, &filled, &[]) } else { vec![] };
        let count = (filled.len() as u32, changes.len() as u32);
        let (wallet_root, changes_root) = self.tdh.insert(n, filled, changes).unwrap();
        let item = TdhDailyApply {
            cycle_day: n,
            wallet_root,
            wallet_count: count.0,
            changes_root,
            changes_count: count.1,
            ..TdhDailyApply::default()
        };
        if prev == Some(0) {
            // The first day the model applies, with none before: the
            // chain's activation day.
            self.params.activation_day = n;
        }
        if prev.is_some() {
            let params = Params {
                rules: chain_tx::rules::Rules { network_id: NETWORK, ..self.params.rules.clone() },
                ..self.params.clone()
            };
            let cx = ApplyContext { params: &params, time_ms: self.time };
            daily::apply(&mut self.state, &item.system_item(), &cx).unwrap();
            // The models have no binding step (CHAIN-SPEC 5.7): each day
            // they apply is read at once, as if the step had caught up, so
            // IDENTITY_CREATE's lag gate (0x020A) never holds them back.
            self.params.activation_day = n;
        } else if n != 0 {
            self.put(&keys::tdh_day(n), &item.record());
            self.put(&keys::meta(), &Meta { tdh_cycle_current: n });
            // The model's first day is the chain's activation day: the
            // binding step has not lagged behind it (CHAIN-SPEC 5.7).
            self.params.activation_day = n;
        }
    }

    /// The model's id for one of ours.
    fn theirs(&self, p: &B32) -> B32 {
        self.alias.iter().find(|(o, _)| o == p).map_or(*p, |(_, t)| *t)
    }

    /// Our id for one the model names.
    fn ours(&self, p: &B32) -> B32 {
        self.alias.iter().find(|(_, t)| t == p).map_or(*p, |(o, _)| *o)
    }

    fn header(&self, h: &Json) -> TxHeader {
        TxHeader {
            rule_version: 1,
            principal: self.ours(&b32(&h["principal"])),
            key_type: u64_of(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: u64_of(&h["nonceLane"]) as u32,
            nonce: u64_of(&h["nonce"]),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: u64_of(&h["feeMode"]) as u8,
            max_fee: s(&h["maxFee"]).parse().unwrap(),
            max_work: self.rules.max_tx_work,
            tip_per_ru: s(&h["tipPerRU"]).parse().unwrap(),
            ..TxHeader::default()
        }
    }

    /// The signed transaction's bytes, its body written by hand so a
    /// string over its bound reaches the decoder as the model's case has
    /// it. The signature is a canonical placeholder: the vectors carry
    /// none.
    fn wire(&self, h: &TxHeader, body: &Json) -> Vec<u8> {
        let mut b = Vec::new();
        let string = |b: &mut Vec<u8>, x: &str| {
            b.extend_from_slice(&(x.len() as u32).to_be_bytes());
            b.extend_from_slice(x.as_bytes());
        };
        let op_type = match s(&body["type"]) {
            // A body that does not decode (step 1): IDENTITY_CREATE's
            // optional legacyId with the tag 2.
            "stub" if body.get("decodeCode").is_some() => {
                b.push(2);
                code::IDENTITY_CREATE
            }
            // An operation whose principal may be zero: PENDING_CLAIM.
            "stub" if body["anyPrincipal"] == true => {
                b.extend_from_slice(&1u32.to_be_bytes());
                b.extend_from_slice(&any_principal_credit());
                code::PENDING_CLAIM
            }
            "stub" if body["create"] == true => {
                b.push(0); // legacyId absent
                string(&mut b, "");
                string(&mut b, "");
                code::IDENTITY_CREATE
            }
            // An operation only a wallet signs: HANDLE_CLAIM.
            "stub" if body["walletOnly"] == true => {
                string(&mut b, "stub");
                string(&mut b, "");
                code::HANDLE_CLAIM
            }
            // draft B: a stub its signer's grant does not list
            // (`granted: false`) is CAPABILITY_REVOKE of another grant,
            // which no grant the replay gives lists and no key holds by
            // right.
            "stub" if body["granted"] == false => {
                b.extend_from_slice(&[0x77; 32]);
                b.extend_from_slice(&1u32.to_be_bytes());
                b.push(0); // p2pSeqCutoff absent
                code::CAPABILITY_REVOKE
            }
            "stub" => {
                b.extend_from_slice(&0u32.to_be_bytes());
                let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[0x11; 32]].concat();
                b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
                b.extend_from_slice(&cid);
                code::PROFILE_REPLACE
            }
            "NONCE_SKIP" => {
                b.extend_from_slice(&b32(&body["keyId"]));
                b.extend_from_slice(&(u64_of(&body["lane"]) as u32).to_be_bytes());
                b.extend_from_slice(&u64_of(&body["newNext"]).to_be_bytes());
                code::NONCE_SKIP
            }
            "HANDLE_CLAIM" => {
                string(&mut b, s(&body["handle"]));
                string(&mut b, s(&body["expectedCurrent"]));
                code::HANDLE_CLAIM
            }
            "IDENTITY_CREATE" => {
                // optional<bytes16>: a present zero stays present, for the
                // decoder to refuse.
                match body["legacyId"].as_str() {
                    None => b.push(0),
                    Some(_) => {
                        b.push(1);
                        b.extend_from_slice(&hex_bytes(&body["legacyId"]));
                    }
                }
                string(&mut b, s(&body["handle"]));
                let cid = hex_bytes(&body["profileDocCid"]);
                b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
                b.extend_from_slice(&cid);
                code::IDENTITY_CREATE
            }
            other => panic!("no body for {other}"),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
        out.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        out.extend_from_slice(&NETWORK);
        h.encode(&mut out);
        out.extend_from_slice(&op_type.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&b);
        let sig = if h.key_type == 2 { vec![0; 64] } else { [&[0u8; 64][..], &[27]].concat() };
        encode_signatures(&[SigEntry { role: 0, key_type: h.key_type, sig, proof: vec![] }], &mut out);
        out
    }

    /// The mempool's verdict before the transaction runs: the header's
    /// lane and top-nonce rules, then the window.
    fn mempool(&self, h: &TxHeader) -> Json {
        let refused = |c: u16| json!({"status": "reject", "code": c});
        if h.nonce_lane > 15 || h.nonce == u64::MAX {
            return refused(codes::HEADER_RULE);
        }
        // The models hold identities only: the namespace is (principal,
        // keyId, lane).
        let next = nonce::expected(&self.state, &h.principal, &h.key_id, h.nonce_lane).unwrap();
        match nonce::mempool_window(next, h.nonce, self.params.nonce_window) {
            Ok(()) => json!({"status": "accept", "code": 0}),
            Err(r) => refused(r.code),
        }
    }

    fn tx(&mut self, header: &Json, body: &Json, named: Option<B32>) -> Json {
        let h = self.header(header);
        let block = Block { height: self.height, time_ms: self.time };
        let env = Env { block, params: &self.params, tdh: &self.tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let bytes = self.wire(&h, body);
        // A stub's own rules: its body's at step 6, before the
        // window; its signers' at step 9, before the nonce.
        let code_of = |k: &str| body.get(k).map(|c| u64_of(c) as u16);
        let a = match chain_tx::admit(&bytes, &self.rules) {
            Ok(_) if code_of("schemaCode").is_some() => {
                return receipt("inadmissible", code_of("schemaCode").unwrap(), 0)
            }
            Ok(a) => a,
            Err(r) => return receipt("inadmissible", r.code, r.detail),
        };
        if let Err(r) = check_window(&a.tx.header, self.time) {
            return receipt("inadmissible", r.code, r.detail);
        }
        if let Some(c) = code_of("authCode") {
            return receipt("inadmissible", c, 0);
        }
        if body["anyPrincipal"] == true {
            // The credit the stub claims, pending to its signer.
            let id = any_principal_credit();
            let to = word_address(&h.key_id).unwrap();
            let pen = typed::Pending { recipient: to, sender: [0x5e; 32], expires_ms: u64::MAX };
            typed::put(&mut self.state, &keys::pending(&id), &pen).unwrap();
            // It holds something in the currency, as every credit does:
            // step 9 refuses a claim of an item that holds none (0x2903,
            // 1.10, 3.6).
            let cur = chain_tx::ids::asset_fake6529();
            chain_exec::money::credit(&mut self.state, chain_state::keys::HolderKind::Pending, &id, &cur, 1).unwrap();
        }
        let out = if body["type"] == "stub" {
            let handler_code = u64_of(&body["handlerCode"]) as u16;
            let op_work = work::base_op_work_in(a.op.code(), &self.params.rules).unwrap();
            tx::execute_with(&self.state, &env, &a, op_work, |_, _| match handler_code {
                0 => Ok(()),
                c => Err(Fail::Rule(Reject::new(c))),
            })
        } else {
            tx::execute(&self.state, &env, &a)
        };
        // draft B: a stub's `resolveCode` stands in for the tip rule, which
        // follows signer resolution and comes before the nonce (5.7). The
        // model's header carries no tip and its principal no policy, so the
        // chain's rule cannot fire here. A refusal before the tip rule is
        // the chain's; any later outcome is the stand-in's, and nothing is
        // written.
        if let Some(c) = code_of("resolveCode") {
            let after_tip = match out.as_ref().unwrap() {
                TxOutcome::Inadmissible(r) => AFTER_TIP.contains(&r.code),
                TxOutcome::Executed(_) => true,
            };
            if after_tip {
                let field = if c == codes::TIP_NEEDS_MONEY { Reject::header(c, 15).detail } else { 0 };
                return receipt("inadmissible", c, field);
            }
        }
        match out.unwrap() {
            TxOutcome::Inadmissible(r) if r.code == codes::KEY_REVOKED && h.key_type == 1 => {
                let mut rc = receipt("inadmissible", r.code, r.detail);
                if let Some(c) = self.grant_first(&h, body) {
                    rc["grantFirst"] = json!(c);
                }
                rc
            }
            TxOutcome::Inadmissible(r) => receipt("inadmissible", r.code, r.detail),
            // Step 9's checks after the nonce refuse it: inadmissible, and
            // its nonce stays unused. The work bound and the block budget
            // name header field 14, maxWork (draft C: 5.4, 6.3).
            TxOutcome::Executed(_) if code_of("postCode").is_some() => {
                let c = code_of("postCode").unwrap();
                let field = if matches!(c, codes::WORK_EXHAUSTED | codes::BLOCK_WORK_FULL) {
                    Reject::header(c, 14).detail
                } else {
                    0
                };
                receipt("inadmissible", c, field)
            }
            TxOutcome::Executed(e) => {
                self.state.apply(&e.diff).unwrap();
                if let (Some(theirs), codes::OK) = (named, e.code) {
                    self.alias.push((ids::object_id(&a.tx_id, 0, ids::kind::PRINCIPAL), theirs));
                }
                receipt(if e.code == codes::OK { "ok" } else { "failed" }, e.code, e.detail)
            }
        }
    }

    /// What the model's signer resolution gives a secp256k1 session key
    /// (draft B, `State.grantRule`): its grant's checks before its
    /// SessionKey's, the grant ACTIVE and the principal's (0x0207), then
    /// the operation one it lists (0x0208). `None` when the grant passes.
    fn grant_first(&self, h: &TxHeader, body: &Json) -> Option<u16> {
        let gk = keys::capability(&h.auth_ref);
        if !records::exists(&self.state, &gk).unwrap() {
            return Some(codes::GRANT_INACTIVE);
        }
        let g = typed::get::<Capability, _>(&self.state, &gk).unwrap();
        if g.status != Capability::ACTIVE || g.grantor != h.principal {
            return Some(codes::GRANT_INACTIVE);
        }
        (body["granted"] == false).then_some(codes::OP_NOT_GRANTED)
    }

    fn system(&mut self, body: &Json) {
        if body["type"] == "TDH_DAILY_APPLY" {
            let leaves = body["clusters"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|c| {
                    let cid = b32(&c["cid"]);
                    c["wallets"].as_array().unwrap().iter().map(move |w| TdhLeaf {
                        wallet: addr(w),
                        cid,
                        ..TdhLeaf::default()
                    })
                })
                .collect();
            let n = typed::get::<Meta, _>(&self.state, &keys::meta()).unwrap().tdh_cycle_current;
            self.hold_day(n + 1, leaves, Some(n));
            return;
        }
        match s(&body["type"]) {
            "PRINCIPAL_STATUS" => {
                let p = self.ours(&b32(&body["principal"]));
                if records::exists(&self.state, &keys::principal(&p)).unwrap() {
                    let pr = self.principal(&p);
                    self.put(&keys::principal(&p), &Principal { status: u64_of(&body["status"]) as u8, ..pr });
                }
                return;
            }
            "UNBIND" => {
                records::remove(&mut self.state, &keys::address_binding(&addr(&body["address"]))).unwrap();
                return;
            }
            "BIND" => {
                let p = self.ours(&b32(&body["principal"]));
                let b = AddressBinding { principal_id: p, via: AddressBinding::CLUSTER, ..Default::default() };
                self.put(&keys::address_binding(&addr(&body["address"])), &b);
                return;
            }
            "MERGE_WORK" => {
                // Stage 7 alone, for the principal merging away: the
                // block's first unit, on a budget of 0.
                let q = self.ours(&b32(&body["from"]));
                let mw = typed::MergeWork { from: q, into: ZERO32, day: 0, stage: 7, matter: 0, next: 0 };
                self.put(&keys::merge_work(), &mw);
                let cooldown = self.params.handle_cooldown_ms;
                let mut notes = Vec::new();
                chain_exec::bindings::merge::step(
                    &mut self.state,
                    0,
                    0,
                    chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                    self.time,
                    self.height,
                    cooldown,
                    &mut notes,
                    &chain_tx::ids::asset_fake6529(),
                    false,
                )
                .unwrap();
                records::remove(&mut self.state, &keys::merge_work()).unwrap();
                return;
            }
            _ => {}
        }
        let p = b32(&body["principal"]).to_owned();
        match s(&body["type"]) {
            "KEY_START" if p == ZERO32 => {}
            "KEY_START" => {
                let k = b32(&body["keyId"]);
                self.ensure_principal(&p);
                let key_type = u64_of(&body["keyType"]) as u8;
                match body.get("grantId").filter(|g| !g.is_null()) {
                    // A wallet: its binding.
                    None => {
                        let b = AddressBinding { principal_id: p, via: AddressBinding::ANCHOR, ..Default::default() };
                        self.put(&keys::address_binding(&word_address(&k).unwrap()), &b);
                    }
                    // A keyType-1 grant to a bound address changes nothing
                    // (0x2101, draft D).
                    Some(_)
                        if key_type == 1
                            && records::exists(&self.state, &keys::address_binding(&word_address(&k).unwrap()))
                                .unwrap() => {}
                    // A session key of either type, ACTIVE under the grant,
                    // keeping its lanesUsed.
                    Some(g) => {
                        let sk = keys::session_key(&p, &k);
                        let lanes = if records::exists(&self.state, &sk).unwrap() {
                            typed::get::<SessionKey, _>(&self.state, &sk).unwrap().lanes_used
                        } else {
                            0
                        };
                        self.put_session_key(&p, &k, key_type, SessionKey::ACTIVE, &b32(g), false);
                        let key = typed::get::<SessionKey, _>(&self.state, &sk).unwrap();
                        self.put(&sk, &SessionKey { lanes_used: lanes, ..key });
                        // draft B: and its grant ACTIVE (`enrollSess`).
                        let gk = keys::capability(&b32(g));
                        let cap = typed::get::<Capability, _>(&self.state, &gk).unwrap();
                        self.put(&gk, &Capability { status: Capability::ACTIVE, ..cap });
                    }
                }
            }
            // A session key's record becomes REVOKED, as CAPABILITY_REVOKE
            // leaves it; a wallet's binding goes.
            "KEY_END" => {
                let k = b32(&body["keyId"]);
                let sk = keys::session_key(&p, &k);
                if records::exists(&self.state, &sk).unwrap() {
                    let key = typed::get::<SessionKey, _>(&self.state, &sk).unwrap();
                    self.put(&sk, &SessionKey { status: SessionKey::REVOKED, ..key.clone() });
                    // draft B: and its grant, as CAPABILITY_REVOKE leaves
                    // both.
                    let gk = keys::capability(&key.grant_id);
                    if records::exists(&self.state, &gk).unwrap() {
                        let g = typed::get::<Capability, _>(&self.state, &gk).unwrap();
                        self.put(&gk, &Capability { status: Capability::REVOKED, ..g });
                    }
                }
                // draft D: an address that is both a secp256k1 session key
                // and a bound wallet stops signing as both.
                if let Some(a) = word_address(&k) {
                    let bk = keys::address_binding(&a);
                    if typed::get::<AddressBinding, _>(&self.state, &bk).unwrap().principal_id == p {
                        records::remove(&mut self.state, &bk).unwrap();
                    }
                }
            }
            // draft B's `capRevoke`: an ACTIVE grant of the principal
            // becomes REVOKED, and so does its key's SessionKey while it
            // names the grant. Bindings stay.
            "CAPABILITY_REVOKE" => {
                let g = b32(&body["grantId"]);
                let gk = keys::capability(&g);
                if !records::exists(&self.state, &gk).unwrap() {
                    return;
                }
                let cap = typed::get::<Capability, _>(&self.state, &gk).unwrap();
                if cap.status != Capability::ACTIVE || cap.grantor != p {
                    return;
                }
                let sk = keys::session_key(&p, &cap.grantee);
                self.put(&gk, &Capability { status: Capability::REVOKED, ..cap });
                if records::exists(&self.state, &sk).unwrap() {
                    let key = typed::get::<SessionKey, _>(&self.state, &sk).unwrap();
                    if key.grant_id == g {
                        self.put(&sk, &SessionKey { status: SessionKey::REVOKED, ..key });
                    }
                }
            }
            other => panic!("no system body {other}"),
        }
    }

    fn expiry(&mut self, body: &Json) {
        if body["item"] == "HANDLE_COOLDOWN_END" {
            // draft D: it runs only if the queue holds it and it is due,
            // and it leaves the queue. The model runs the item the case
            // names, where the chain's queue runs its due items in order:
            // the replay runs the named one and queues the others again,
            // in their order.
            let want = items::cooldown_end(s(&body["handle"]), u64_of(&body["dueTime"]));
            let queue_families = [keys::family::QUEUE, keys::family::QUEUE_BUCKET, keys::family::QUEUE_ITEM];
            let mut queued = Vec::new();
            for (k, _) in self.state.range(&keys::family::QUEUE_ITEM.to_be_bytes(), None, usize::MAX).unwrap() {
                let (bucket, seq) = (
                    u64::from_be_bytes(k[3..11].try_into().unwrap()),
                    u64::from_be_bytes(k[11..19].try_into().unwrap()),
                );
                queued.push(chain_state::queue::item(&self.state, k[2], bucket, seq).unwrap());
            }
            let Some(at) = queued.iter().position(|it| *it == want) else { return };
            if want.due_time > self.time {
                return;
            }
            queued.remove(at);
            let mut o = Overlay::new(&self.state);
            items::run_item(&mut o, &want, self.time, &chain_tx::ids::asset_fake6529()).unwrap();
            let d = o.into_diff();
            self.state.apply(&d).unwrap();
            for f in queue_families {
                for (k, _) in self.state.range(&f.to_be_bytes(), None, usize::MAX).unwrap() {
                    chain_state::state::StateWrite::delete(&mut self.state, &k).unwrap();
                }
            }
            for it in queued {
                chain_state::queue::add(&mut self.state, chain_state::queue::EXPIRY, self.time, it).unwrap();
            }
            return;
        }
        let it: Item = match s(&body["item"]) {
            "HANDLE_COOLDOWN_END" => items::cooldown_end(s(&body["handle"]), u64_of(&body["dueTime"])),
            "NAMESPACE_CLEANUP" => {
                let p = self.ours(&b32(&body["principal"]));
                items::namespace_cleanup(&b32(&body["objectRef"]), &p, &b32(&body["keyId"]), self.time)
            }
            // The grant the replay keeps for the key ends now.
            "GRANT_END" => {
                let g = b32(&body["objectRef"]);
                let gk = keys::capability(&g);
                // The model's item names the grant and a key, and acts only
                // while that key's SessionKey names the grant; the chain's
                // names the grant alone, whose own key it ends. An item that
                // pairs the grant with another key, which the chain's queue
                // can't hold, runs nothing, as in the model.
                let named = (self.ours(&b32(&body["principal"])), b32(&body["keyId"]));
                if records::exists(&self.state, &gk).unwrap() {
                    let cap = typed::get::<Capability, _>(&self.state, &gk).unwrap();
                    if (cap.grantor, cap.grantee) != named {
                        // draft B: the grant ends, the other key's records
                        // stay.
                        records::remove(&mut self.state, &gk).unwrap();
                        return;
                    }
                }
                if records::exists(&self.state, &gk).unwrap() {
                    let cap = typed::get::<Capability, _>(&self.state, &gk).unwrap();
                    self.put(&gk, &Capability { expires_at: self.time, ..cap });
                }
                items::grant_end(&g, self.time)
            }
            other => panic!("no expiry item {other}"),
        };
        let mut o = Overlay::new(&self.state);
        items::run_item(&mut o, &it, self.time, &chain_tx::ids::asset_fake6529()).unwrap();
        let d = o.into_diff();
        self.state.apply(&d).unwrap();
    }

    // ---------------------------------------------------------- reading

    /// The key fields of every record of a family.
    fn entries(&self, family: u16) -> Vec<Vec<Value>> {
        let prefix = family.to_be_bytes();
        self.state
            .range(&prefix, None, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, _)| decode_key(&k).unwrap().1)
            .collect()
    }

    fn key_b32(v: &Value) -> B32 {
        v.as_b32().unwrap()
    }

    fn family(&self, name: &str) -> Json {
        let mut out: Vec<Json> = Vec::new();
        match name {
            "Nonce" => {
                for k in self.entries(keys::family::NONCE) {
                    let (p, id, lane) = (Self::key_b32(&k[0]), Self::key_b32(&k[1]), k[2].as_uint().unwrap() as u32);
                    let n = typed::get::<typed::Nonce, _>(&self.state, &keys::nonce(&p, &id, lane)).unwrap();
                    out.push(json!({"principal": hex(&self.theirs(&p)), "keyId": hex(&id), "lane": lane, "next": dec(n.next)}));
                }
            }
            "NonceFloor" => {
                for k in self.entries(keys::family::PRINCIPAL) {
                    let p = Self::key_b32(&k[0]);
                    let floor = self.principal(&p).nonce_floor;
                    if floor > 0 {
                        out.push(json!({"principal": hex(&p), "floor": dec(floor)}));
                    }
                }
            }
            "Principal" => {
                for k in self.entries(keys::family::PRINCIPAL) {
                    let p = Self::key_b32(&k[0]);
                    let pr = self.principal(&p);
                    out.push(json!({"principal": hex(&self.theirs(&p)), "status": pr.status, "handle": pr.handle}));
                }
            }
            "AddressBinding" => {
                for k in self.entries(keys::family::ADDRESS_BINDING) {
                    let a: [u8; 20] = k[0].as_bytes().unwrap().try_into().unwrap();
                    let b = typed::get::<AddressBinding, _>(&self.state, &keys::address_binding(&a)).unwrap();
                    out.push(json!({"address": hex(&a), "principalId": hex(&self.theirs(&b.principal_id))}));
                }
            }
            "SessionKey" => {
                for k in self.entries(keys::family::SESSION_KEY) {
                    let (p, id) = (Self::key_b32(&k[0]), Self::key_b32(&k[1]));
                    let sk = typed::get::<SessionKey, _>(&self.state, &keys::session_key(&p, &id)).unwrap();
                    let mut r = json!({
                        "principal": hex(&p),
                        "keyId": hex(&id),
                        "keyType": sk.key_type,
                        "status": sk.status,
                        "grantId": hex(&sk.grant_id),
                    });
                    // draft D: the nonce cases give `lanesUsed`.
                    if self.kind == Kind::Nonce {
                        r["lanesUsed"] = json!(sk.lanes_used);
                    }
                    out.push(r);
                }
            }
            "Handle" => {
                for k in self.entries(keys::family::HANDLE) {
                    let name = k[0].as_str().unwrap();
                    let h = typed::get::<Handle, _>(&self.state, &keys::handle(name)).unwrap();
                    out.push(json!({
                        "handle": name,
                        "principalId": hex(&self.theirs(&h.principal_id)),
                        "status": h.status,
                        "since": dec(h.since),
                        "reservedUntil": dec(h.reserved_until),
                    }));
                }
            }
            "LegacyId" => {
                for k in self.entries(keys::family::LEGACY_ID) {
                    let uuid: [u8; 16] = k[1].as_bytes().unwrap().try_into().unwrap();
                    let l = typed::get::<LegacyId, _>(&self.state, &keys::legacy_id(LegacyId::PROFILE, &uuid)).unwrap();
                    let reservation = l.reservation.map_or(Json::Null, |r| {
                        json!({
                            "handle": r.handle,
                            "wallets": r.wallets.iter().map(|w| hex(w)).collect::<Vec<_>>(),
                            "cid": hex(&r.cid),
                            "reservedUntil": dec(r.reserved_until),
                        })
                    });
                    out.push(json!({"legacyId": hex(&uuid), "objectId": hex(&self.theirs(&l.object_id)), "reservation": reservation}));
                }
            }
            "TdhWallet" => {
                let n = typed::get::<Meta, _>(&self.state, &keys::meta()).unwrap().tdh_cycle_current;
                for l in self.tdh.leaves(n).unwrap_or_default() {
                    out.push(json!({"cycleDay": n, "address": hex(&l.wallet), "cid": hex(&l.cid), "walletTDH": dec(l.wallet_tdh)}));
                }
            }
            "QueueItem" => {
                for (k, _) in self.state.range(&keys::family::QUEUE_ITEM.to_be_bytes(), None, usize::MAX).unwrap() {
                    let (q, bucket, seq) = (
                        k[2],
                        u64::from_be_bytes(k[3..11].try_into().unwrap()),
                        u64::from_be_bytes(k[11..19].try_into().unwrap()),
                    );
                    let it = chain_state::queue::item(&self.state, q, bucket, seq).unwrap();
                    if it.kind == chain_state::queue::HANDLE_COOLDOWN_END {
                        let handle = String::from_utf8(it.data).unwrap();
                        out.push(json!({"kind": "HANDLE_COOLDOWN_END", "handle": handle, "dueTime": dec(it.due_time)}));
                    }
                }
            }
            "Capability" => {
                for (k, _) in self.state.range(&keys::family::CAPABILITY.to_be_bytes(), None, usize::MAX).unwrap() {
                    let g = typed::get::<Capability, _>(&self.state, &k).unwrap();
                    out.push(json!({"grantId": hex(&k[2..34]), "grantor": hex(&self.theirs(&g.grantor)),
                                    "granteeKind": g.grantee_kind, "grantee": hex(&g.grantee), "ops": g.ops,
                                    "status": model_grant_status(g.status), "budgets": []}));
                }
            }
            other => panic!("no reader for {other}"),
        }
        sorted(out)
    }
}

fn sorted(mut v: Vec<Json>) -> Json {
    v.sort_by_key(|x| x.to_string());
    Json::Array(v)
}

// ------------------------------------------------------- comparing

/// A difference between the replay and the model, and whether it is one
/// of the known kinds.
#[derive(Debug)]
struct Diff {
    what: String,
    known: Option<&'static str>,
}

fn run_case(kind: Kind, case: &Json) -> Vec<Diff> {
    let mut r = Run::new(kind, case);
    let mut diffs = Vec::new();
    let mut receipts = Vec::new();
    let mut mempool = Vec::new();
    let case_height = r.height;
    for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
        r.height = op.get("block").and_then(|b| b.get("height")).map_or(case_height, u64_of);
        match s(&op["op"]) {
            "tx" => {
                let h = r.header(&op["header"]);
                let mut m = r.mempool(&h);
                m["txIndex"] = json!(i);
                let named = op.get("newPrincipalId").map(b32);
                let mut rc = r.tx(&op["header"], &op["body"], named);
                rc["txIndex"] = json!(i);
                mempool.push((h.nonce, m));
                receipts.push((h.nonce, rc));
            }
            "system" if op["body"]["type"] == "EXPIRY_APPLY" => r.expiry(&op["body"]),
            "system" => r.system(&op["body"]),
            "clock" => r.time = r.time.max(u64_of(&op["timeMs"])),
            other => panic!("op {other}"),
        }
    }

    // No other kind of difference is known.
    let known: Option<&'static str> = None;

    // Receipts, one by one.
    let theirs = case["receipts"].as_array().unwrap();
    assert_eq!(theirs.len(), receipts.len(), "{}: receipts", case["id"]);
    for ((_, mine), theirs) in receipts.iter().zip(theirs) {
        let mut mine = mine.clone();
        let grant_first = mine.as_object_mut().unwrap().remove("grantFirst");
        if theirs.get("detail").is_none() {
            mine.as_object_mut().unwrap().remove("detail");
        }
        if &mine != theirs {
            let order = grant_first.is_some_and(|c| c == theirs["code"]);
            let known = if order { Some(SECP_ORDER) } else { known };
            diffs.push(Diff { what: format!("receipt: mine {mine}, theirs {theirs}"), known });
        }
    }

    // The mempool, before each transaction.
    if let Some(theirs) = case.get("expect").and_then(|e| e.get("mempool")).and_then(Json::as_array) {
        assert_eq!(theirs.len(), mempool.len(), "{}: mempool", case["id"]);
        for ((_, mine), theirs) in mempool.iter().zip(theirs) {
            if mine != theirs {
                diffs.push(Diff { what: format!("mempool: mine {mine}, theirs {theirs}"), known });
            }
        }
    }

    // Expected nonces.
    if let Some(theirs) = case.get("expect").and_then(|e| e.get("expectedNonce")).and_then(Json::as_array) {
        for t in theirs {
            let (p, k, lane) = (b32(&t["principal"]), b32(&t["keyId"]), u64_of(&t["lane"]) as u32);
            let mine = nonce::expected(&r.state, &p, &k, lane).unwrap();
            if dec(mine) != t["nonce"] {
                diffs.push(Diff { what: format!("expected nonce of {t}: mine {mine}"), known });
            }
        }
    }

    // Families, each whole.
    let post = case["post"].as_object().unwrap();
    for (name, theirs) in post {
        if name == "Meta" {
            let n = typed::get::<Meta, _>(&r.state, &keys::meta()).unwrap().tdh_cycle_current;
            let mine = json!({"timeMs": dec(r.time), "tdhCycleCurrent": n});
            if &mine != theirs {
                diffs.push(Diff { what: format!("Meta: mine {mine}, theirs {theirs}"), known: None });
            }
            continue;
        }
        let mine = r.family(name);
        let theirs = sorted(theirs.as_array().unwrap().clone());
        if mine != theirs {
            diffs.push(Diff { what: format!("{name}: mine {mine}, theirs {theirs}"), known });
        }
    }
    diffs
}

fn replay(file: &str, kind: Kind) -> (usize, BTreeMap<&'static str, usize>, BTreeMap<&'static str, usize>) {
    let v = load(file);
    let mut replayed = 0;
    let mut skipped: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut known: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut unexplained = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        if let Some(why) = skip_reason(case) {
            *skipped.entry(why).or_default() += 1;
            continue;
        }
        replayed += 1;
        let diffs = run_case(kind, case);
        let mut kinds = BTreeSet::new();
        for d in diffs {
            match d.known {
                Some(k) => {
                    kinds.insert(k);
                }
                None => unexplained.push(format!("{}: {}", case["id"], d.what)),
            }
        }
        for k in kinds {
            *known.entry(k).or_default() += 1;
        }
    }
    println!("{file}: {} cases, {replayed} replayed", v["cases"].as_array().unwrap().len());
    for (why, n) in &skipped {
        println!("  skipped {n}: {why}");
    }
    for (what, n) in &known {
        println!("  known difference in {n} cases: {what}");
    }
    assert!(unexplained.is_empty(), "{} differences:\n{}", unexplained.len(), unexplained.join("\n"));
    (replayed, skipped, known)
}

#[test]
fn the_nonce_vectors() {
    let (replayed, skipped, known) = replay("nonce.json", Kind::Nonce);
    // draft A: 236 cases; run/13 gives one grant id two session keys.
    // The model follows 1.4's order for a secp256k1 session key,
    // so SECP_ORDER, 18 cases, is 0.
    assert_eq!(replayed, 235);
    assert_eq!(skipped, BTreeMap::from([(GRANT_TWO_KEYS, 1)]), "{skipped:?}");
    assert_eq!(known.get(SECP_ORDER), None, "{known:?}");
    assert!(known.is_empty(), "{known:?}");
}

#[test]
fn the_handle_vectors() {
    // draft B: 186 cases.
    let (replayed, skipped, known) = replay("handle.json", Kind::Handle);
    assert_eq!(replayed, 186);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert!(known.is_empty(), "{known:?}");
}

#[test]
fn a_session_key_namespace_through_the_vectors_shape() {
    // The replay's own synthesized grant must not hide a real check: a
    // session key under a revoked grant is refused at step 9.
    let case = json!({
        "id": "own/revoked-grant",
        "kind": "nonce",
        "block": {"baseFee": "0"},
        "pre": {"Nonce": [], "NonceFloor": [], "AddressBinding": [], "SessionKey": [
            {"principal": hex(&[0x0a; 32]), "keyId": hex(&[0x5a; 32]), "keyType": 2, "status": 1, "grantId": hex(&[0x6a; 32])}
        ]},
        "ops": [], "post": {}, "receipts": []
    });
    let mut r = Run::new(Kind::Nonce, &case);
    let gk = keys::capability(&[0x6a; 32]);
    let g = typed::get::<Capability, _>(&r.state, &gk).unwrap();
    typed::put(&mut r.state, &gk, &Capability { status: Capability::REVOKED, ..g }).unwrap();
    let header = json!({
        "principal": hex(&[0x0a; 32]), "keyType": 2, "keyId": hex(&[0x5a; 32]), "authRef": hex(&[0x6a; 32]),
        "nonceLane": 0, "nonce": "0", "feeMode": 3, "maxFee": "0", "tipPerRU": "0"
    });
    let rc = r.tx(&header, &json!({"type": "stub", "create": false, "handlerCode": 0}), None);
    let detail = Reject::header(codes::GRANT_INACTIVE, 5).detail;
    assert_eq!(rc, receipt("inadmissible", codes::GRANT_INACTIVE, detail));
}
