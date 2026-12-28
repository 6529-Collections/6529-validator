//! Signing rules (P61 1.9, opened by rule version 9, "Shared accounts and
//! identity policies"): the reads an account's members need, and a
//! co-signer's description of a transaction from its bytes alone.
//!
//! - `GET /v1/policy/{account}`: an identity's or a shared account's
//!   AccountPolicy record as the next block reads it: a change that has
//!   come due is in force (`chain_exec::policy::settled`), with `seq` + 1.
//!   Each class's rule comes as a tree (MEMBER, ALL, ANY, AT_LEAST, and the
//!   time and weight nodes by name) and as figures the app words it with:
//!   the fewest and the most signers a set meeting it by the minimal-set
//!   rule holds, and the members that meet it alone. An identity's bound
//!   wallets come with whether each has signed on this chain (a member
//!   must have, 0x2206), and the policy's own body, the flat form
//!   POLICY_SET takes.
//! - `GET /v1/policy/by-member/{address}`: the accounts whose policy in
//!   force or waiting change names a wallet, and whether that wallet is
//!   proven and which identity it is bound to.
//! - `GET /v1/shared/{account}`: a shared account: its policy as above,
//!   its balance in the currency and its creation height.
//! - `POST /v1/describe`: given a transaction's unsigned bytes and the
//!   signatures gathered so far, what this node makes of it, from the bytes
//!   alone: its txId and typed data, the class and the rule its signers
//!   must meet as the head stands, who has signed and who still can, the
//!   fee and who pays it, its window, its nonce, and what it would do. A
//!   signing request travels between members as text (node-ui's
//!   cosign.js); no word of it is trusted, since this answer is
//!   re-derived here. From rule version 9 a signature may be keyType 5's
//!   or 6's with its proof, entry 0 may be a passkey, and a wallet with a
//!   policy at entry 0 is judged by its own rules (kind `wallet`). From
//!   rule version 10 a shared account's signers count through each
//!   member's own wallet, as step 9 counts them (chain-exec
//!   `signer::check_shared`). From rule version 18 entry 0 may be a
//!   contract wallet's keyType 3, keyId its address: describe names that
//!   wallet and reads its own rules, but no signature of the request is
//!   its, so such a transaction is never complete here. From rule version
//!   19 a contract wallet's delegate signs for it with keyType 24, and an
//!   item can be one:
//!   - `{ sig, keyType: 24 }` signs entry 0 for keyId's wallet, over the
//!     txId;
//!   - `{ sig, keyType: 24, proof }` signs a later entry for the wallet
//!     whose address is `proof`, over WalletDelegateSign, which names the
//!     role.
//!
//!   Describe reads the wallet's WalletDelegate record and takes the item
//!   only when its key is the wallet's delegate. A later item takes the
//!   role its signature names (`wallet_delegates::later_message`).

use chain_exec::typed::{self, AccountPolicy, Principal};
use chain_exec::wallet::WalletRecord;
use chain_exec::Fail;
use chain_state::keys::{self, family, HolderKind, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::approvals::KEY_TYPE_CONTRACT;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, MemberWallet, SignedTx};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::header::{encode_signatures, SigEntry, ROLE_COSIGNER, ROLE_JOINER, ROLE_SIGNER, ROLE_SPONSOR};
use chain_tx::ops::{code, Op, CANCEL_PROPOSAL, CANCEL_RECOVERY, CANCEL_WEAKENING};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::shared::{self, class, node, AddressTest, Policy, PolicyNode};
use chain_tx::sig::{self, Native, Verifier};
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::{self as wr, Path, WalletOp};
use node_api::hex::{h, h32};
use serde_json::{json, Map, Value as J};

use super::reads::ApiError;
use super::wallets::read_error;
use super::Views;

/// The class's name as the app's routes and words use it.
pub fn class_name(c: u8) -> &'static str {
    match c {
        class::MONEY => "money",
        class::POLICY => "policy",
        class::RECOVERY => "recovery",
        _ => "other",
    }
}

/// A rule's tree from its root, the run's last node: MEMBER as `member`
/// (its index), ALL, ANY and AT_LEAST with their inputs `of`, AFTER and
/// DELAY with their arguments, any weight node by its op. Inputs that are
/// not earlier nodes read as nothing, as `shared::evaluate` reads them.
pub fn tree(nodes: &[PolicyNode]) -> J {
    match nodes.len() {
        0 => J::Null,
        n => node_json(nodes, n - 1, 0),
    }
}

fn node_json(nodes: &[PolicyNode], i: usize, depth: usize) -> J {
    let n = &nodes[i];
    let first = n.arg.first().copied();
    // Step 6 holds a rule to depth 4; a stored one never goes deeper.
    let of = || -> Vec<J> {
        if depth >= shared::MAX_DEPTH + 4 {
            return Vec::new();
        }
        n.inputs.iter().map(|&j| usize::from(j)).filter(|&j| j < i).map(|j| node_json(nodes, j, depth + 1)).collect()
    };
    let num = || n.arg.iter().fold(0u64, |a, &b| a.wrapping_shl(8) | u64::from(b));
    match n.op {
        node::MEMBER => json!({ "op": "member", "member": first }),
        node::ALL => json!({ "op": "all", "of": of() }),
        node::ANY => json!({ "op": "any", "of": of() }),
        node::AT_LEAST => json!({ "op": "atLeast", "k": first, "of": of() }),
        node::AFTER => json!({ "op": "after", "ms": num().to_string() }),
        node::DELAY => json!({ "op": "delay", "hours": num() }),
        op => json!({ "op": "weight", "code": op }),
    }
}

/// Which sets of a policy's members meet one class's rule in direct mode,
/// over all 2^n sets of its n members (at most 16): the rule's value
/// (`shared::evaluate`, time and weight nodes false), the minimal-set rule
/// (`shared::minimal_set_ok`: it holds, and fails without any one signer),
/// and whether a set can still grow into a minimal one. So the app can
/// refuse a signature that would make the set more than the rule needs
/// (0x0212) before any wallet signs it.
pub struct Sets {
    n: usize,
    sat: Vec<bool>,
    minimal: Vec<bool>,
    reach: Vec<bool>,
}

impl Sets {
    pub fn of(nodes: &[PolicyNode], members: usize) -> Sets {
        let n = members.min(16);
        let size = 1usize << n;
        let sat: Vec<bool> = (0..size).map(|x| shared::evaluate(nodes, x as u16, None)).collect();
        let minimal: Vec<bool> =
            (0..size).map(|x| sat[x] && (0..n).filter(|b| x >> b & 1 == 1).all(|b| !sat[x & !(1 << b)])).collect();
        // reach[x]: some minimal set holds x (a superset sum over the bits).
        let mut reach = minimal.clone();
        for b in 0..n {
            for x in 0..size {
                if x >> b & 1 == 0 && reach[x | 1 << b] {
                    reach[x] = true;
                }
            }
        }
        Sets { n, sat, minimal, reach }
    }

    fn at(v: &[bool], set: u16) -> bool {
        v.get(usize::from(set)).copied().unwrap_or(false)
    }

    /// The rule holds with `set`.
    pub fn meets(&self, set: u16) -> bool {
        Sets::at(&self.sat, set)
    }

    /// `set` meets the rule by the minimal-set rule: step 9 admits it.
    pub fn complete(&self, set: u16) -> bool {
        Sets::at(&self.minimal, set)
    }

    /// More signers can still make `set` a minimal one.
    pub fn can_complete(&self, set: u16) -> bool {
        Sets::at(&self.reach, set)
    }

    /// Member `m`'s signature keeps `set` on the way to a minimal set.
    pub fn helps(&self, set: u16, m: usize) -> bool {
        m < self.n && set >> m & 1 == 0 && Sets::at(&self.reach, set | 1 << m)
    }

    fn minimal_sizes(&self, within: u16) -> impl Iterator<Item = u32> + '_ {
        self.minimal
            .iter()
            .enumerate()
            .filter(move |(x, ok)| **ok && *x as u16 & within == within)
            .map(|(x, _)| (x as u32).count_ones())
    }

    /// The fewest signers of any minimal set; `None` when no set meets
    /// the rule.
    pub fn fewest(&self) -> Option<u32> {
        self.minimal_sizes(0).min()
    }

    /// The most signers of any minimal set: what a draft reserves work for.
    pub fn most(&self) -> Option<u32> {
        self.minimal_sizes(0).max()
    }

    /// The fewest signatures `set` still needs; `None` when it can't
    /// become a minimal set.
    pub fn fewest_more(&self, set: u16) -> Option<u32> {
        let have = u32::from(set).count_ones();
        self.minimal_sizes(set).min().map(|k| k - have)
    }

    /// The members that meet the rule alone.
    pub fn alone(&self) -> Vec<usize> {
        (0..self.n).filter(|&m| Sets::at(&self.minimal, 1 << m)).collect()
    }
}

/// A policy's members' addresses, in member order (a member that is no
/// address word, which step 6 refuses, as the zero address).
fn member_addresses(p: &Policy) -> Vec<[u8; 20]> {
    p.members.iter().map(|m| word_address(&m.id).unwrap_or([0; 20])).collect()
}

/// One class's rule: its tree and figures.
fn rule_json(p: &Policy, c: u8) -> Option<J> {
    let r = p.rule(c)?;
    let sets = Sets::of(r.nodes, p.members.len());
    let direct = !r.nodes.iter().any(|n| node::is_proposal_only(n.op));
    Some(json!({
        "class": class_name(c),
        "tree": tree(r.nodes),
        "direct": direct,
        "fewest": sets.fewest(),
        "most": sets.most(),
        "alone": sets.alone(),
    }))
}

/// A policy as JSON: its members (with `bound` for an identity's), each
/// class's rule, and its flat form as POLICY_SET's body takes it.
pub fn policy_json(p: &Policy, bound: Option<&AddressTest<'_>>) -> J {
    let members: Vec<J> = member_addresses(p)
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let mut m = json!({ "index": i, "address": h(a) });
            if let Some(b) = bound {
                m["bound"] = json!(b(a));
            }
            m
        })
        .collect();
    let rules: Vec<J> =
        [class::MONEY, class::POLICY, class::RECOVERY].iter().filter_map(|&c| rule_json(p, c)).collect();
    json!({
        "version": p.version,
        "members": members,
        "rules": rules,
        "recovery": p.rule(class::RECOVERY).is_some(),
        "body": body_json(p),
    })
}

/// The flat form, as POST /v1/draft takes POLICY_SET's, RECOVERY_START's
/// and SHARED_CREATE's body.
pub fn body_json(p: &Policy) -> J {
    json!({
        "version": p.version,
        "members": p.members.iter().map(|m| json!({ "kind": m.kind, "id": h32(&m.id) })).collect::<Vec<_>>(),
        "nodes": p.nodes.iter().map(|n| json!({
            "class": n.class,
            "op": n.op,
            "inputs": n.inputs,
            "arg": h(&n.arg),
        })).collect::<Vec<_>>(),
    })
}

fn kind_name(k: u8) -> &'static str {
    match k {
        Principal::PERSON => "identity",
        Principal::SHARED => "shared",
        _ => "other",
    }
}

fn status_name(s: u8) -> &'static str {
    match s {
        Principal::ACTIVE => "active",
        Principal::HELD => "held",
        Principal::MERGING => "merging",
        Principal::MERGED => "merged",
        _ => "other",
    }
}

fn pending_kind(k: u8) -> &'static str {
    match chain_exec::typed::PendingPolicy::base(k) {
        chain_exec::typed::PendingPolicy::WEAKENING => "weakening",
        chain_exec::typed::PendingPolicy::RECOVERY => "recovery",
        _ => "other",
    }
}

/// Whether address `a` has signed on this chain (its Receivable, 1.10):
/// only such a wallet can be a policy's new member (0x2206).
pub fn proven(s: &State, a: &[u8; 20]) -> Result<bool, ApiError> {
    Ok(records::exists(s, &keys::receivable(a))?)
}

/// `GET /v1/policy/{account}`: the account's signing rules as the next
/// block reads them at `now_ms`. 404 when no principal has that id.
pub fn account_rules(s: &State, account: &B32, now_ms: u64) -> Result<J, ApiError> {
    let pk = keys::principal(account);
    if !records::exists(s, &pk)? {
        return Err(ApiError::not_found("no identity or shared account has that id"));
    }
    let pr: Principal = typed::get(s, &pk)?;
    let identity = pr.kind == Principal::PERSON;
    let bound_to = |a: &[u8; 20]| chain_exec::policy::bound_to(s, a).ok().flatten() == Some(*account);
    let bound: Option<&AddressTest<'_>> = if identity { Some(&bound_to) } else { None };
    let mut out = json!({
        "account": h32(account),
        "kind": kind_name(pr.kind),
        "status": status_name(pr.status),
        "policy": J::Null,
        "pending": J::Null,
        "seq": J::Null,
        "nowMs": now_ms.to_string(),
    });
    // A record that can't be the account's is 422 `unreadable_rules`
    // (`super::wallets::read_error`), here and in describe, never a 500.
    if let Some(rec) = chain_exec::policy::record(s, account).map_err(read_error)? {
        // A change due at `now_ms` is the policy in force (1.9). One with
        // bit 7 (rule version 19) still waits for its item, whatever the
        // time (`PendingPolicy::waits_at`).
        let came_due = rec.pending.as_ref().is_some_and(|p| !p.waits_at(now_ms));
        let rec: AccountPolicy = chain_exec::policy::settled(rec, now_ms).map_err(read_error)?;
        out["policy"] = policy_json(&rec.policy, bound);
        out["seq"] = json!(rec.seq.to_string());
        out["cameDue"] = json!(came_due);
        if let Some(p) = &rec.pending {
            out["pending"] = json!({
                "kind": pending_kind(p.kind),
                "waitsForItem": chain_exec::typed::PendingPolicy::flagged(p.kind),
                "appliesAtMs": p.applies_at_ms.to_string(),
                "policy": policy_json(&p.policy, bound),
            });
        }
    }
    if identity {
        // Its wallets, each with whether it can be a member: bound, and
        // proven (1.10). From rule version 9 its first rules are signed by
        // every one of them.
        let mut wallets = Vec::new();
        for w in chain_exec::bindings::bound_wallets(s, account)? {
            wallets.push(json!({ "address": h(&w), "proven": proven(s, &w)? }));
        }
        out["wallets"] = J::Array(wallets);
    }
    Ok(out)
}

/// `GET /v1/shared/{account}`: a shared account, its rules, balance and
/// creation height. 404 for any other principal.
pub fn shared_account(s: &State, account: &B32, now_ms: u64, currency: &B32) -> Result<J, ApiError> {
    let pk = keys::principal(account);
    if !records::exists(s, &pk)? {
        return Err(ApiError::not_found("no shared account has that id"));
    }
    let pr: Principal = typed::get(s, &pk)?;
    if pr.kind != Principal::SHARED {
        return Err(ApiError::not_found("that id is not a shared account's"));
    }
    let mut out = account_rules(s, account, now_ms)?;
    let held = chain_exec::money::balance(s, HolderKind::Principal, account, currency)?;
    out["createdHeight"] = json!(pr.created_height);
    out["balance"] = json!({ "asset": h32(currency), "available": held.to_string() });
    // The next number of its one namespace (1.9: (account, 0, lane 0)),
    // whoever signs first.
    out["nextNonce"] = json!(chain_exec::nonce::expected(s, account, &ZERO32, 0)?.to_string());
    Ok(out)
}

/// The most AccountPolicy records one by-member read scans.
pub const MAX_POLICY_SCAN: usize = 50_000;

/// `GET /v1/policy/by-member/{address}`: every account whose policy in
/// force, or whose waiting change, names `a`, and what the chain says of
/// the wallet itself.
pub fn by_member(s: &State, a: &[u8; 20], now_ms: u64) -> Result<J, ApiError> {
    let prefix = KeyBuilder::new(family::ACCOUNT_POLICY).build();
    let mut after: Option<Vec<u8>> = None;
    let mut seen = 0usize;
    let mut rows = Vec::new();
    loop {
        let page = s.range(&prefix, after.as_deref(), 1_024)?;
        let done = page.len() < 1_024;
        for (k, v) in &page {
            seen += 1;
            if seen > MAX_POLICY_SCAN {
                return Err(ApiError::unavailable("too many signing rules to scan here"));
            }
            let Some(account) = k.get(prefix.len()..prefix.len() + 32).and_then(|b| <B32>::try_from(b).ok()) else {
                continue;
            };
            // An identity's or a shared account's rules are schemaVersion
            // 1. A wallet's own rules are schemaVersion 2, at its address
            // word, and no account's policy (`GET /v1/wallets/{W}` reads
            // them): the scan passes over them, and over a record that
            // can't be read, which names no one, so neither fails the read.
            if records::schema_version_of(v) != Some(records::SCHEMA_VERSION) {
                continue;
            }
            let Ok(f) = records::decode_value(family::ACCOUNT_POLICY, v) else { continue };
            let Some(rec) = <AccountPolicy as typed::Record>::from_fields(&f) else { continue };
            let Ok(rec) = chain_exec::policy::settled(rec, now_ms) else { continue };
            let member = rec.policy.member_index(a).is_some();
            let waiting = rec.pending.as_ref().is_some_and(|p| p.policy.member_index(a).is_some());
            if !member && !waiting {
                continue;
            }
            let pr: Principal = typed::get(s, &keys::principal(&account))?;
            let classes: Vec<&str> = [class::MONEY, class::POLICY, class::RECOVERY]
                .into_iter()
                .filter(|&c| rule_names(&rec.policy, c, a))
                .map(class_name)
                .collect();
            rows.push(json!({
                "account": h32(&account),
                "kind": kind_name(pr.kind),
                "handle": if pr.handle.is_empty() { J::Null } else { json!(pr.handle) },
                "member": member,
                "inWaitingChange": waiting,
                "classes": classes,
            }));
        }
        match page.last() {
            Some((k, _)) if !done => after = Some(k.clone()),
            _ => break,
        }
    }
    let mut out = wallet_facts(s, a)?;
    out["accounts"] = J::Array(rows);
    Ok(out)
}

/// `GET /v1/policy/wallet/{address}`: what a form asks of a wallet it
/// names, without by-member's scan: whether it has signed on the chain
/// (only such a wallet can be a member, 1.10) and the identity it is in.
pub fn wallet_facts(s: &State, a: &[u8; 20]) -> Result<J, ApiError> {
    let bound = chain_exec::policy::bound_to(s, a)?;
    Ok(json!({
        "wallet": h(a),
        "proven": proven(s, a)?,
        "boundTo": bound.map(|p| h32(&p)),
    }))
}

/// Whether class `c`'s rule names `a` in a MEMBER node.
fn rule_names(p: &Policy, c: u8, a: &[u8; 20]) -> bool {
    let Some(i) = p.member_index(a) else { return false };
    p.rule(c).is_some_and(|r| r.nodes.iter().any(|n| n.op == node::MEMBER && n.arg.first() == Some(&(i as u8))))
}

// ------------------------------------------------------------ describe

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::bad(m)
}

fn unhex(s: Option<&J>, what: &str) -> Result<Vec<u8>, ApiError> {
    s.and_then(J::as_str)
        .filter(|s| s.starts_with("0x"))
        .and_then(chain_tx::hash::unhex)
        .ok_or_else(|| bad(format!("{what}: 0x hex")))
}

/// A gathered signature, as the request carries it: a wallet's signature
/// over txId, 65 bytes of keyType 1, or from rule version 9 keyType 5's or
/// 6's 64 bytes with its proof. From rule version 19 it can also be a
/// contract wallet's delegate's, keyType 24's 65 bytes (`read`). Its role
/// is not taken from the request: the node works it out from the key
/// address the signature proves (entry 0, IDENTITY_JOIN's joining wallet,
/// or a co-signer). A later keyType-24 item's role is the one its
/// signature names.
struct Gathered {
    key_type: u8,
    sig: Vec<u8>,
    proof: Vec<u8>,
    /// The key address the signature proves over txId, or the code its
    /// refusal gives. For a keyType-24 item it is the contract wallet it
    /// signs for, as step 8 takes the entry's address.
    from: Result<[u8; 20], u16>,
    /// The P-256 key a keyType 5 or 6 proof carries (`sig::p256_key_bytes`),
    /// for step 8's one-key rule.
    q: Option<[u8; 33]>,
    /// A keyType-24 item's key address d, the wallet's delegate, which
    /// step 8's one-entry rule reads beside its wallet
    /// (`wallet_delegates::OneEntry`). `None` for any other item.
    key: Option<[u8; 20]>,
    /// The role a later keyType-24 item signed for. `None` for entry 0's
    /// form and for any other item.
    role: Option<u8>,
}

/// What reading a gathered item takes: the txId and its network, the rule
/// set at the next slot, the head's state, and the header's entry 0, its
/// key type and keyId's wallet.
struct GatherCtx<'a> {
    tx_id: B32,
    network_id: B32,
    rules: &'a chain_tx::rules::Rules,
    s: &'a State,
    key_type0: u8,
    entry0: Option<[u8; 20]>,
}

impl Gathered {
    /// Item `i` of the request's list: a bare 0x hex string (keyType 1, as
    /// before), or `{ sig, keyType, proof }`. keyType 1 is recovered as
    /// before; 5 and 6 are proved by `sig::wallet_signer`, where the rule
    /// set at the next slot opens them, else `KEY_TYPE_NOT_ALLOWED`; 24 is
    /// a delegate's ([`Gathered::delegate`]).
    fn read(g: &J, i: usize, at: &GatherCtx<'_>) -> Result<Gathered, ApiError> {
        let (tx_id, rules) = (&at.tx_id, at.rules);
        let what = format!("signatures[{i}]");
        let kinds = if wd::signs(rules) { "1, 5, 6 or 24" } else { "1, 5 or 6" };
        let (key_type, raw, proof) = match g {
            J::Object(m) => {
                let key_type = match m.get("keyType") {
                    None | Some(J::Null) => 1,
                    Some(k) => k
                        .as_u64()
                        .and_then(|k| u8::try_from(k).ok())
                        .ok_or_else(|| bad(format!("{what}: keyType {kinds}")))?,
                };
                let proof = match m.get("proof") {
                    None | Some(J::Null) => Vec::new(),
                    p => unhex(p, &format!("{what}: proof"))?,
                };
                (key_type, unhex(m.get("sig"), "a signature")?, proof)
            }
            _ => (1, unhex(Some(g), "a signature")?, Vec::new()),
        };
        let from = match key_type {
            1 => {
                let sig: [u8; 65] = raw.as_slice().try_into().map_err(|_| bad("a signature: 65 bytes"))?;
                if !proof.is_empty() {
                    return Err(bad(format!("{what}: keyType 1 carries no proof")));
                }
                match sig::check_secp256k1_encoding(&sig) {
                    Err(_) => Err(codes::NONCANONICAL_SIGNATURE),
                    Ok(()) => Native.recover_secp256k1(tx_id, &sig).map_err(|_| codes::BAD_SIGNATURE),
                }
            }
            KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => {
                if raw.len() != 64 {
                    return Err(bad(format!("{what}: 64 bytes for keyType {key_type}")));
                }
                if proof.is_empty() {
                    return Err(bad(format!("{what}: keyType {key_type} needs its proof")));
                }
                if rules.key_types.contains(&key_type) {
                    sig::wallet_signer(&Native, tx_id, key_type, &raw, &proof).map_err(|e| e.code())
                } else {
                    Err(codes::KEY_TYPE_NOT_ALLOWED)
                }
            }
            KEY_TYPE_DELEGATE if wd::signs(rules) => return Gathered::delegate(&what, raw, proof, at),
            KEY_TYPE_DELEGATE => Err(codes::KEY_TYPE_NOT_ALLOWED),
            _ => return Err(bad(format!("{what}: keyType {kinds}"))),
        };
        let q = from.is_ok().then(|| sig::p256_key_bytes(key_type, &proof)).flatten();
        Ok(Gathered { key_type, sig: raw, proof, from, q, key: None, role: None })
    }

    /// A keyType-24 item (rule version 19): 65 bytes by a contract wallet's
    /// delegate, read as step 8 reads the entry (`entry_keys`, then the
    /// record's check):
    /// - with no proof, entry 0's form, for keyId's wallet w, over the
    ///   txId, which only a keyType-24 header takes;
    /// - with a proof, a later entry's form, for the wallet w whose address
    ///   the proof is, over WalletDelegateSign. That message names the
    ///   role, so the role is the one of a co-signer's, a joiner's or a
    ///   merge's entry (`LATER_ROLES`) whose message recovers w's delegate.
    ///
    /// Its key must be `WalletDelegate[w]`'s delegate as the head stands
    /// (`wallet_delegate`, none while the Ethereum input is frozen), else
    /// 0x0205 KEY_NOT_BOUND. A signature that is not canonical is 0x0202,
    /// and an entry 0 that doesn't recover is 0x0201.
    fn delegate(what: &str, raw: Vec<u8>, proof: Vec<u8>, at: &GatherCtx<'_>) -> Result<Gathered, ApiError> {
        let sig: [u8; 65] = raw.as_slice().try_into().map_err(|_| bad(format!("{what}: 65 bytes for keyType 24")))?;
        let w: [u8; 20] = match proof.len() {
            0 if at.key_type0 == KEY_TYPE_DELEGATE => {
                at.entry0.ok_or_else(|| bad(format!("{what}: no wallet at entry 0 for keyType 24")))?
            }
            0 => return Err(bad(format!("{what}: a later keyType-24 item's proof is its wallet's address"))),
            _ => <[u8; 20]>::try_from(proof.as_slice())
                .ok()
                .filter(|w| *w != [0; 20])
                .ok_or_else(|| bad(format!("{what}: a keyType-24 proof is a wallet's address, 20 bytes")))?,
        };
        let delegate = chain_exec::wallet_delegates::wallet_delegate(at.s, at.rules, &w).map_err(read_error)?;
        let recover = |m: &B32| Native.recover_secp256k1(m, &sig).ok();
        let (from, key, role) = if sig::check_secp256k1_encoding(&sig).is_err() {
            (Err(codes::NONCANONICAL_SIGNATURE), None, None)
        } else if proof.is_empty() {
            match recover(&at.tx_id) {
                None => (Err(codes::BAD_SIGNATURE), None, None),
                Some(d) if Some(d) == delegate => (Ok(w), Some(d), None),
                Some(_) => (Err(codes::KEY_NOT_BOUND), None, None),
            }
        } else {
            let signed = wd::LATER_ROLES.iter().find_map(|&r| {
                let d = recover(&wd::later_message(&at.tx_id, r, &w, &at.network_id))?;
                (Some(d) == delegate).then_some((r, d))
            });
            match signed {
                Some((r, d)) => (Ok(w), Some(d), Some(r)),
                None => (Err(codes::KEY_NOT_BOUND), None, None),
            }
        };
        Ok(Gathered { key_type: KEY_TYPE_DELEGATE, sig: raw, proof, from, q: None, key, role })
    }

    /// Its signature entry's shape, for the stand-in list: key type,
    /// signature length and proof length.
    fn shape(&self) -> (u8, usize, usize) {
        (self.key_type, self.sig.len(), self.proof.len())
    }
}

/// A proved signature describe keeps: its role, its key address, and the
/// item it came from.
struct Take<'a> {
    role: u8,
    addr: [u8; 20],
    g: &'a Gathered,
}

/// What a co-signer's signature is checked against, as step 9 reads the
/// principal at the head.
enum Need {
    /// One signer: entry 0.
    One,
    /// Every wallet bound to the identity: its first rules (rule version 9).
    Every(Vec<[u8; 20]>),
    /// A class's rule of the policy in force.
    Rule { class: u8, policy: Policy },
    /// Nothing can sign it: RECOVERY_START of an identity with no rules.
    None,
    /// Entry 0's wallet W has a policy in force (rule version 9, B5): W's
    /// own rules govern whatever the principal, and its co-signers are W's
    /// members (chain-exec `tx::admit_signed_at`, `wallet::admit`).
    Wallet,
}

/// `POST /v1/describe` over the hub's views, at the pool's base fees.
pub fn describe_request(hub: &super::Hub, body: &[u8]) -> Result<J, ApiError> {
    let views = hub.views().ok_or_else(|| ApiError::unavailable("no chain state yet"))?;
    let req: J = serde_json::from_slice(body).map_err(|e| bad(format!("a JSON object: {e}")))?;
    let o = req.as_object().ok_or_else(|| bad("a JSON object"))?;
    let base_fees = hub.driver().and_then(|d| (d.read)()).map(|r| r.base_fees.clone());
    let review = describe(&views, o, base_fees.as_deref())?;
    hub.wallet_review(&views, o.get("unsigned"), review)
}

/// `POST /v1/describe`: `{ unsigned, signatures, entry0Key?, cosignKeys? }`,
/// each signature a bare 0x string (keyType 1) or `{ sig, keyType, proof }`;
/// `entry0Key` is the key address the page means to sign entry 0 with,
/// for `rule.entry0Alone` and `rule.withCosignKeys` alone; `cosignKeys`
/// (at most 16) the key addresses it means to add as co-signers, for
/// `rule.withCosignKeys` alone. From rule version 10 a shared account's
/// members count through their own wallets (`rule.members[]`'s `wallet`,
/// `keys`, `met`, `needs` and `fits`), and `rule.verdict` is step 9's own
/// check over the list the submit sends. For a wallet with a policy at
/// entry 0 (kind `wallet`), `rule.verdict` is W's own rules and
/// `rule.feeStep` the rest of step 9, its fee step (`wallet_rule`). See the
/// module's doc.
pub fn describe(views: &Views, o: &Map<String, J>, base_fees: Option<&[(u8, u128)]>) -> Result<J, ApiError> {
    let head = &views.head;
    let s = &head.state;
    let slot = head.at.slot.saturating_add(1);
    let rules = views.schedule.rules_at(slot).ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    // The next slot's start, as precheck and a block judge the window, a
    // policy's waiting change and W's bucket (`draft::precheck`).
    let now = views.schedule.slot_start_ms(slot).unwrap_or(views.made_ms);
    let unsigned = unhex(o.get("unsigned"), "unsigned")?;
    if unsigned.len() > rules.max_tx_bytes {
        return Err(bad("unsigned: longer than a transaction may be"));
    }
    let mut whole = unsigned.clone();
    encode_signatures(&[], &mut whole);
    let tx = SignedTx::decode(&whole)
        .or_else(|original| {
            // An unsigned description is a read. Do not widen submit or admission.
            let tx = SignedTx::decode_admitted(&whole, rules).map_err(|_| original)?;
            if tx.network_id == views.network_id
                && tx.network_id == rules.network_id
                && tx.header.rule_version == rules.version
                && ((tx.op_version == 1
                    && (rules.joint_19() || rules.private_full_19())
                    && matches!(tx.op_type, 0x0b07 | 0x0b08 | 0x0b15))
                    || envelope::champion_registry_in(&tx.network_id, rules.version, tx.op_type, tx.op_version, Some(rules)).is_some()
                    // A wallet can return any form the active joint table just
                    // drafted. Verify the unsigned bytes again before review.
                    || (rules.joint_19() && rules.accepts_op(tx.op_type, tx.op_version))
                    || crate::send::ticket_payment(rules, tx.op_type, tx.op_version))
            {
                Ok(tx)
            } else {
                Err(original)
            }
        })
        .map_err(|r| super::draft::reject_error(r, "the request's bytes"))?;
    // The bytes must be one transaction's, nothing before or after.
    if tx.unsigned_bytes().ok().as_deref() != Some(&unsigned[..]) {
        return Err(bad("unsigned: these bytes are not exactly one transaction"));
    }
    if tx.network_id != views.network_id {
        return Err(ApiError::new(422, "other_network", "This request is for another network than this node's."));
    }
    let tx_id = tx.tx_id().map_err(|e| bad(format!("no txId: {}", e.0)))?;
    let hd = tx.header.clone();
    super::draft::check_mirror_principal(rules, tx.op_type, &hd.principal)?;
    // Entry 0's wallet W: keyId's, for a wallet's key (keyType 1, or 5 and 6
    // from rule version 9, a contract wallet's 3 from rule version 18, or
    // its delegate's 24 from rule version 19) with no grant, as
    // `tx_ops::signing_wallet` names it; none for a session key. A keyType-3
    // entry 0 signs no txId (APPROVAL_PROVE proves its approval), so no
    // item is its, and the answer is never complete for it. A keyType-24
    // entry 0 is the delegate's item in entry 0's form (`Gathered::delegate`).
    let wallet_key =
        matches!(hd.key_type, 1 | KEY_TYPE_CONTRACT | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN | KEY_TYPE_DELEGATE);
    let entry0 = (wallet_key && hd.auth_ref == ZERO32).then(|| word_address(&hd.key_id)).flatten();
    // W's own policy in force, which step 8 and step 9 read under wallet
    // rules whatever the principal (B5; chain-exec `wallet::of_tx`): entry
    // 0 is then a member's key, and every co-signer is W's member.
    let wallet_rec: Option<([u8; 20], WalletRecord)> = match entry0 {
        Some(w) if rules.wallet_policies() => {
            chain_exec::wallet::in_force_in(s, rules, &w, now).map_err(super::draft::wallet_read_error)?.map(|r| (w, r))
        }
        _ => None,
    };
    let champion = matches!(tx.op_type, 0x1103 | 0x1109 | 0x110d | 0x1112..=0x1114);
    let form = (tx.op_type, tx.op_version);
    let rotation = super::wallet_committee::rotation_quote(rules, form, &tx.body)?;
    let extra =
        envelope::wallet_form_registry_in(&tx.network_id, hd.rule_version, tx.op_type, tx.op_version, Some(rules))
            .map_err(|_| bad("This chain doesn't accept that form of the operation."))?;
    let mixed = form == (chain_tx::mixed::MIXED_REQUEST, chain_tx::mixed::VERSION);
    let reg = if let Some(reg) = extra {
        reg
    } else if mixed {
        chain_tx::schema::mixed_registry()
    } else if champion {
        envelope::champion_registry_in(&tx.network_id, hd.rule_version, tx.op_type, tx.op_version, Some(rules))
            .ok_or_else(|| bad("This chain doesn't accept that form of the operation."))?
    } else {
        chain_tx::schema::devnet_registry()
    };
    let op = if extra.is_some() {
        envelope::wallet_form_draft(rules, tx.op_type, tx.op_version, &tx.body)
            .ok_or_else(|| bad("Check the fields for this operation."))?
    } else if form == (code::PROPOSAL_APPROVE, 2) {
        // With an empty list only the version distinguishes the two bodies.
        tx.body
            .as_struct()
            .and_then(chain_tx::network::ProposalApprove2::from_fields)
            .map(Op::ProposalApprove2)
            .ok_or_else(|| bad("Check the approval entries."))?
    } else if champion {
        let parsed = envelope::champion_draft(rules, tx.op_type, tx.op_version, &tx.body)
            .ok_or_else(|| bad("Check the fields for this champion action."))?;
        parsed.check(&hd, rules).map_err(|r| super::draft::reject_error(r, "the champion action"))?;
        parsed
    } else {
        Op::from_value(tx.op_type, &tx.body).ok_or_else(|| bad("no typed body for this operation here"))?
    };
    super::draft::check_seed_fields(&tx, &op, rules)?;
    let joiner = match &op {
        Op::IdentityJoin(j) => Some(j.wallet),
        _ => None,
    };
    // The signatures so far, each proved over txId.
    let list = match o.get("signatures") {
        None | Some(J::Null) => Vec::new(),
        Some(J::Array(a)) => a.clone(),
        _ => return Err(bad("signatures: a list")),
    };
    if list.len() > 2 + rules.max_cosigners.max(1) {
        return Err(bad("signatures: more than a transaction carries"));
    }
    let at = GatherCtx { tx_id, network_id: tx.network_id, rules, s, key_type0: hd.key_type, entry0 };
    let gathered: Vec<Gathered> =
        list.iter().enumerate().map(|(i, g)| Gathered::read(g, i, &at)).collect::<Result<_, _>>()?;
    // The key address the page means to sign entry 0 with, for
    // `entry0Alone` alone: a hint, never a role.
    let entry0_key = match o.get("entry0Key") {
        None | Some(J::Null) => None,
        k => {
            let raw = unhex(k, "entry0Key")?;
            Some(<[u8; 20]>::try_from(raw.as_slice()).map_err(|_| bad("entry0Key: 0x and 40 hex digits"))?)
        }
    };
    // The key addresses the page means to add as co-signers, for
    // `rule.withCosignKeys` alone (rule version 10's shared accounts): a
    // hint, never a role.
    let cosign_keys: Vec<[u8; 20]> = match o.get("cosignKeys") {
        None | Some(J::Null) => Vec::new(),
        Some(J::Array(a)) if a.len() <= 16 => a
            .iter()
            .map(|k| {
                let raw = unhex(Some(k), "cosignKeys")?;
                <[u8; 20]>::try_from(raw.as_slice()).map_err(|_| bad("cosignKeys: each 0x and 40 hex digits"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(bad("cosignKeys: a list of at most 16 key addresses")),
    };
    // Which proved item is entry 0: the first of the header's key type
    // whose key address is W, or, with a policy on W, a member of it
    // (step 8's comparison, or step 9's membership check). A later
    // keyType-24 item, which signed for a later role, is never entry 0; nor
    // is it the joiner's unless that is the role it signed for.
    let entry0_key_of = |g: &Gathered, a: &[u8; 20]| {
        g.key_type == hd.key_type
            && g.role.is_none()
            && match &wallet_rec {
                None => Some(*a) == entry0,
                Some((_, r)) => r.policy.member_index(a).is_some(),
            }
    };
    let e0_at = gathered.iter().position(|g| g.from.as_ref().is_ok_and(|a| entry0_key_of(g, a)));
    let joiner_at = gathered.iter().position(|g| {
        let joins = g.role.is_none_or(|r| r == ROLE_JOINER);
        joins && g.from.as_ref().is_ok_and(|a| Some(*a) == joiner)
    });
    // The principal as the head stands.
    let principal = hd.principal;
    let pr: Option<Principal> = if principal == ZERO32 || !records::exists(s, &keys::principal(&principal))? {
        None
    } else {
        Some(typed::get(s, &keys::principal(&principal))?)
    };
    let shared_acct = pr.as_ref().is_some_and(|p| p.kind == Principal::SHARED);
    if (tx.op_type, tx.op_version) == (0x110d, 2) && !shared_acct {
        return Err(bad("A payment mandate requires a shared wallet."));
    }
    let identity = pr.as_ref().is_some_and(|p| p.kind == Principal::PERSON);
    let bound_to_p = |a: &[u8; 20]| identity && chain_exec::policy::bound_to(s, a).ok().flatten() == Some(principal);
    let in_force = match pr.as_ref() {
        Some(_) => chain_exec::policy::in_force(s, &principal, now).map_err(read_error)?,
        None => None,
    };
    // From rule version 10 a shared account's signers are judged through
    // each member's own wallet, ahead of a wallet's own rules
    // (chain-exec `signer::check_shared`, as `tx::admit_signed_at` orders
    // them): a plain member counts by its own address, any other key for
    // the first member whose wallet policy names it.
    let by_wallets = pr.as_ref().is_some_and(|p| chain_exec::signer::shared_by_wallets(rules, p));
    let member_recs: Vec<Option<WalletRecord>> = match (&in_force, by_wallets) {
        (Some(f), true) => {
            chain_exec::signer::member_wallets(s, rules, &f.policy, now).map_err(super::draft::wallet_read_error)?
        }
        _ => Vec::new(),
    };
    let member_wallets: Vec<MemberWallet<'_>> = member_recs
        .iter()
        .map(|r| match r {
            None => MemberWallet::Plain,
            Some(rec) => MemberWallet::Ruled { policy: &rec.policy, locked: rec.locked(now) },
        })
        .collect();
    // The member a key counts for, by its index in the policy.
    let member_of = |k: &[u8; 20]| -> Option<usize> {
        let f = in_force.as_ref().filter(|_| by_wallets)?;
        envelope::shared_key_members(&f.policy, &member_wallets, &[*k], tx.op_type, rules)[0]
    };
    // A wallet removing itself is a POLICY operation under identity
    // policies when the rules in force, or their waiting change, name it
    // (chain-tx's `self_removal_governed`, as step 9 passes the pending
    // change): one member leaving alone would rewrite every rule.
    let pending_policy = match chain_exec::policy::record(s, &principal).map_err(read_error)? {
        Some(r) if identity => chain_exec::policy::settled(r, now).map_err(read_error)?.pending.map(|p| p.policy),
        _ => None,
    };
    let names = |p: &Policy, w: &[u8; 20]| p.member_index(w).is_some();
    let leaving = identity
        && rules.identity_policies()
        && matches!(&op, Op::IdentityRemove(r) if Some(r.wallet) == entry0)
        && entry0
            .zip(in_force.as_ref())
            .is_some_and(|(w, f)| names(&f.policy, &w) || pending_policy.as_ref().is_some_and(|q| names(q, &w)));
    // Steps 1 to 6 on a copy with stand-in signatures, for the class and
    // the body's limits; step 8 is the proving above. Entry 0 and the
    // joiner take their gathered item's key type and lengths, or the
    // header's key type (keyType 5 and 6 at the draft's stand-in proof,
    // keyType 3 in step 5's one shape for entry 0, no signature and no
    // proof) and keyType 1 while none is gathered; the co-signers' shapes
    // are the caller's.
    let e0_shape = match e0_at {
        Some(i) => gathered[i].shape(),
        None => match hd.key_type {
            k @ (2 | chain_tx::private_groups::KEY_TYPE_EPOCH) => (k, 64, 0),
            KEY_TYPE_CONTRACT => (KEY_TYPE_CONTRACT, 0, 0),
            k @ (KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) => {
                let (sig_len, proof_len) = super::draft::stand_in_proof(k, None)?;
                (k, sig_len, proof_len)
            }
            k => (k, 65, 0),
        },
    };
    let joiner_shape = joiner_at.map_or((1, 65, 0), |i| gathered[i].shape());
    // A later keyType-24 entry's proof is a wallet, never zero (step 5,
    // `wallet_delegates::entry_form`): the joiner's own for the joiner,
    // else a stand-in address of the same length.
    let entry_of = |role: u8, (key_type, sig, proof): (u8, usize, usize)| SigEntry {
        role,
        key_type,
        sig: vec![0; sig],
        proof: match (key_type, joiner) {
            (KEY_TYPE_DELEGATE, Some(j)) if role == ROLE_JOINER => j.to_vec(),
            (KEY_TYPE_DELEGATE, _) => vec![1; proof],
            _ => vec![0; proof],
        },
    };
    let stand = |cosigners: &[(u8, usize, usize)]| -> Vec<SigEntry> {
        let mut v = vec![entry_of(ROLE_SIGNER, e0_shape)];
        // Fee mode 2's sponsor entry, entry 1 (P61 "Fee sponsors"), an
        // Ethereum signature, so steps 1 to 6 and step 9 judge the
        // transaction as it will be sent. It stands in for the sponsor's
        // approval, which describe never sees or checks: `submit` leaves
        // entry 1 out, and a mode 2 answer holds only once the sponsor's
        // own signature is added outside describe.
        if hd.fee_mode == 2 {
            v.push(entry_of(ROLE_SPONSOR, (1, 65, 0)));
        }
        if joiner.is_some() {
            v.push(entry_of(ROLE_JOINER, joiner_shape));
        }
        v.extend(cosigners.iter().map(|&c| entry_of(ROLE_COSIGNER, c)));
        v
    };
    let mut probe = tx.clone();
    probe.signatures = stand(&[]);
    let admitted = probe.encode().ok().map(|b| envelope::admit(&b, rules));
    let (op_class, admission) = match &admitted {
        Some(Ok(a)) => (a.policy_class_in(rules.ptdh_classes()).or(leaving.then_some(class::POLICY)), J::Null),
        Some(Err(r)) => (None, refusal_json(*r)),
        None => (None, json!({ "code": "encode", "words": "The request's bytes don't make a transaction." })),
    };
    let need = if by_wallets {
        match &in_force {
            Some(f) => Need::Rule { class: op_class.unwrap_or(class::MONEY), policy: f.policy.clone() },
            None => Need::None,
        }
    } else if wallet_rec.is_some() {
        Need::Wallet
    } else if shared_acct {
        match &in_force {
            Some(f) => Need::Rule { class: op_class.unwrap_or(class::MONEY), policy: f.policy.clone() },
            None => Need::None,
        }
    } else if identity {
        let cosigned = gathered
            .iter()
            .enumerate()
            .any(|(i, g)| g.from.is_ok_and(|a| Some(i) != e0_at && Some(a) != entry0 && Some(a) != joiner));
        match (&in_force, op_class) {
            (Some(f), Some(c)) => Need::Rule { class: c, policy: f.policy.clone() },
            (Some(f), None) if cosigned => Need::Rule { class: class::MONEY, policy: f.policy.clone() },
            (None, _) if rules.identity_policies() && tx.op_type == code::POLICY_SET => {
                Need::Every(chain_exec::bindings::bound_wallets(s, &principal)?)
            }
            (None, _) if tx.op_type == code::RECOVERY_START => Need::None,
            _ => Need::One,
        }
    } else {
        Need::One
    };
    // Each signature: whose it is, the role it takes, and whether step 8
    // and step 9 would take it.
    let mut set: u16 = 0;
    let mut takes: Vec<Take<'_>> = Vec::new();
    let mut sig_rows = Vec::with_capacity(gathered.len());
    let mut seen: Vec<[u8; 20]> = Vec::new();
    // One P-256 key is one signer (step 8 at rule version 9), whatever key
    // type or rpId an item gives it.
    let mut seen_q: Vec<[u8; 33]> = Vec::new();
    // The delegates' key addresses so far (rule version 19).
    let mut seen_keys: Vec<[u8; 20]> = Vec::new();
    // Entry 0's item comes first, as step 8 checks entry 0 first: a later
    // item with its key address or its P-256 key is the one that is twice.
    if let Some(g) = e0_at.map(|i| &gathered[i]) {
        seen.extend(g.from.as_ref().ok().copied());
        seen_q.extend(g.q);
        seen_keys.extend(g.key);
    }
    for (i, g) in gathered.iter().enumerate() {
        let is_e0 = Some(i) == e0_at;
        let (mut row, keep) = match g.from {
            Err(c) => (
                json!({ "address": J::Null, "keyType": g.key_type, "ok": false, "problem": problem(c),
                        "code": format!("0x{c:04x}") }),
                None,
            ),
            Ok(a) if !is_e0 && signed_before(&seen, &seen_q, &seen_keys, &a, g) => {
                (json!({ "address": h(&a), "keyType": g.key_type, "ok": false, "problem": "twice" }), None)
            }
            Ok(a) => {
                if !is_e0 {
                    seen.push(a);
                    seen_q.extend(g.q);
                    seen_keys.extend(g.key);
                }
                let role = if is_e0 {
                    ROLE_SIGNER
                } else if Some(a) == joiner {
                    ROLE_JOINER
                } else {
                    ROLE_COSIGNER
                };
                let fault = match (&need, role) {
                    // A later keyType-24 item signed for one role, which
                    // must be the role it takes here.
                    _ if g.role.is_some_and(|r| r != role) => Some("other_role"),
                    (_, ROLE_SIGNER) | (_, ROLE_JOINER) => None,
                    // W's members alone co-sign for W (B5); the verdict
                    // below holds them to W's rules.
                    (Need::Wallet, _) => wallet_rec
                        .as_ref()
                        .is_none_or(|(_, r)| r.policy.member_index(&a).is_none())
                        .then_some("not_member"),
                    (Need::Rule { .. }, _) if by_wallets => member_of(&a).is_none().then_some("not_member"),
                    (Need::Rule { policy, .. }, _) => match policy.member_index(&a) {
                        None => Some("not_member"),
                        Some(_) if identity && !bound_to_p(&a) => Some("not_bound"),
                        Some(_) => None,
                    },
                    (Need::Every(ws), _) if ws.contains(&a) => None,
                    (Need::Every(_), _) => Some("not_bound"),
                    _ => Some("not_needed"),
                };
                if fault.is_none() {
                    if let (Need::Rule { policy, .. }, false) = (&need, by_wallets) {
                        if let Some(i) = policy.member_index(&a).filter(|&i| i < 16) {
                            set |= 1 << i;
                        }
                    }
                }
                let wallet = (role == ROLE_SIGNER).then(|| entry0.map(|w| h(&w))).flatten();
                let mut row = json!({ "address": h(&a), "keyType": g.key_type, "role": role, "ok": fault.is_none(),
                                      "problem": fault, "wallet": wallet });
                // A delegate's item: the contract wallet is `address`, and
                // the key that signed for it is `delegate`.
                if let Some(d) = g.key {
                    row["delegate"] = json!(h(&d));
                }
                if let (true, Some(f)) = (by_wallets, in_force.as_ref()) {
                    let member = member_of(&a).and_then(|j| member_addresses(&f.policy).get(j).copied());
                    row["member"] = json!(member.map(|m| h(&m)));
                }
                (row, fault.is_none().then_some(Take { role, addr: a, g }))
            }
        };
        if let Some(t) = keep {
            takes.push(t);
        }
        // From rule version 10 every row of a shared account's names the
        // member its key counts for: none for an item that doesn't prove or
        // is there twice.
        if by_wallets && in_force.is_some() && row.get("member").is_none() {
            row["member"] = J::Null;
        }
        sig_rows.push(row);
    }
    let signed = |a: &[u8; 20]| takes.iter().any(|t| t.addr == *a);
    let e0_key = takes.iter().find(|t| t.role == ROLE_SIGNER).map(|t| t.addr);
    let has0 = e0_key.is_some();
    let has_joiner = joiner.is_none_or(|a| signed(&a));
    // The co-signers' key addresses, ascending, as step 8 orders them.
    let mut cos_addrs: Vec<[u8; 20]> = takes.iter().filter(|t| t.role == ROLE_COSIGNER).map(|t| t.addr).collect();
    cos_addrs.sort();
    // The rule and how far the signatures are from meeting it.
    // Step 9's bound over a list of co-signer shapes (how many fit): a
    // wallet with a policy adds its AccountPolicy read at its CE maximum,
    // and for a currency payment its EverydaySpend at the read price, as
    // the draft counts them; from rule version 10 a shared account's
    // payment reads no wallet's bucket (its members' records instead).
    let stored = super::draft::stored_bound(head, &op, &principal, rules);
    let has_policy = in_force.is_some();
    let payment = matches!(&op, Op::BalanceTransfer(t) if t.asset_id == rules.currency_asset);
    let wallet_read = match &wallet_rec {
        Some(_) => wr::WALLET_POLICY_READ_MAX + if payment && !by_wallets { rules.prices().read() } else { 0 },
        None => 0,
    } + chain_exec::signer::member_wallets_read(s, rules, &principal, now)
        .map_err(super::draft::wallet_read_error)?;
    // The group's key signs alone. Use the same work bound as the draft.
    let epoch_key = hd.is_epoch_key() && rules.private_groups();
    let actions = chain_tx::actions::active(rules);
    let delivery = (actions && chain_tx::delivery::OPS.contains(&tx.op_type))
        .then(|| super::draft::delivery_inputs(s, &op))
        .transpose()?;
    let claim = if actions && form == (chain_tx::standing::CLAIM, 1) && admission.is_null() {
        claim_prices(s, &op)?
    } else {
        None
    };
    let batch_work = if actions && mixed && admission.is_null() { mixed_price(s, &probe, &op, rules)? } else { None };
    let bound_with = |c: &[(u8, usize, usize)]| {
        if let Some(q) = &rotation {
            let mut t = tx.clone();
            t.signatures = stand(c);
            q.payer(&hd, t.encode().ok()?.len())?;
        }
        if epoch_key {
            return if c.is_empty() { chain_tx::private_groups::epoch_bound(tx.op_type, rules) } else { None };
        }
        if let Some((export, first)) = delivery {
            return chain_tx::work::delivery::admission_bound(&op, &stand(c), rules, has_policy, export, first)
                .and_then(|b| b.checked_add(wallet_read));
        }
        if actions && mixed {
            return if c.is_empty() { batch_work } else { None };
        }
        if let Some((estimate, actual)) = claim {
            let bound = chain_tx::work::admission_bound_stored(&op, &stand(c), rules, has_policy, &stored)?;
            return bound.checked_sub(estimate)?.checked_add(actual)?.checked_add(wallet_read);
        }
        if champion {
            chain_tx::work::admission_bound_for_header(&op, &stand(c), rules, has_policy, &stored, &hd)
        } else {
            chain_tx::work::admission_bound_stored(&op, &stand(c), rules, has_policy, &stored)
        }
        .map(|b| b.saturating_add(wallet_read))
    };
    // Whether `k1` keyType 1 and `pk` passkey co-signers more fit beside
    // those taken: maxCosigners and the header's maxWork.
    let taken_shapes: Vec<(u8, usize, usize)> =
        takes.iter().filter(|t| t.role == ROLE_COSIGNER).map(|t| t.g.shape()).collect();
    let fits_more = |k1: usize, pk: usize| -> bool {
        let mut shapes = taken_shapes.clone();
        shapes.extend(std::iter::repeat_n((1, 65, 0), k1));
        shapes.extend(std::iter::repeat_n((KEY_TYPE_WEBAUTHN, 64, super::draft::WEBAUTHN_DRAFT_PROOF), pk));
        shapes.len() <= rules.max_cosigners && bound_with(&shapes).is_some_and(|b| b <= hd.max_work)
    };
    // The co-signers a submit leaves out, by key address.
    let mut drop_keys: Vec<[u8; 20]> = Vec::new();
    // A wallet's first policy (POLICY_SET at opVersion 2, principal zero,
    // no record yet): its new members that never signed need a NEW_SIGNER
    // entry, which describe doesn't carry (chain-exec
    // `wallet::first_policy`, as `no_policy` runs it), so it is never
    // complete here; step 9 admits it and its handler refuses it 0x2206,
    // charged. A sign-up's first policy is one. It takes no co-signer: one
    // here is a stray, left out of the submit list, and `needed` reads W's
    // own signature alone, so none is passed.
    let first_needed: Option<Vec<[u8; 20]>> = match (&admitted, entry0) {
        (Some(Ok(a)), Some(w))
            if wallet_rec.is_none() && principal == ZERO32 && chain_exec::wallet::is_first_policy(rules, a, false) =>
        {
            match chain_exec::wallet::first_policy(s, a, &w, &[], &[]) {
                Ok(step) => Some(step.needed),
                Err(Fail::Rule(_)) => None,
                Err(Fail::Stop(e)) => return Err(e.into()),
            }
        }
        _ => None,
    };
    let (rule, complete) = match &need {
        Need::One => (json!({ "kind": "one", "signer": entry0.map(|a| h(&a)) }), has0),
        Need::None => (json!({ "kind": "none" }), false),
        Need::Every(ws) => {
            let rows: Vec<J> = ws.iter().map(|w| json!({ "address": h(w), "signed": signed(w) })).collect();
            let all = ws.iter().all(signed) && takes.iter().all(|t| ws.contains(&t.addr) || Some(t.addr) == joiner);
            (json!({ "kind": "every", "wallets": rows }), has0 && all)
        }
        Need::Wallet => {
            let Some(wallet) = wallet_rec.as_ref() else { return Err(bad("no wallet policy")) };
            // The transaction as a submit of these signatures sends it, the
            // co-signers' entries in: the length step 9's fee step prices.
            let sized = {
                let mut t = tx.clone();
                t.signatures = stand(&taken_shapes);
                t.encode().ok().and_then(|b| envelope::admit(&b, rules).ok())
            };
            let ctx = WalletCtx {
                s,
                rules,
                admitted: match &admitted {
                    Some(Ok(a)) => Some(a),
                    _ => None,
                },
                wallet,
                cos: &cos_addrs,
                op: &op,
                principal,
                pr: pr.as_ref(),
                now,
                base_fees,
                sized: sized.as_ref(),
                bound: bound_with(&taken_shapes),
            };
            let (r, ok) = wallet_rule(&ctx, e0_key, entry0_key)?;
            (r, has0 && ok)
        }
        Need::Rule { class: c, policy } => {
            let nodes = policy.rule(*c).map(|r| r.nodes).unwrap_or(&[]);
            let sets = Sets::of(nodes, policy.members.len());
            // Entry 0 must be a member too; its absence is a fault. Under
            // rule version 9 keyId's own member (bound to p, for an
            // identity); from 10 the member keyId names, else the one keyId
            // counts for as a key, as step 9 binds entry 0
            // (`check_shared_signers`).
            let e0_member = match by_wallets {
                true => entry0.and_then(|a| policy.member_index(&a).or_else(|| member_of(&a))),
                false => entry0
                    .and_then(|a| policy.member_index(&a))
                    .filter(|_| entry0.is_some_and(|a| !identity || bound_to_p(&a))),
            };
            // Rule version 10: each member counted through its own wallet,
            // and the verdict from execution's own check.
            let ctx = SharedCtx {
                s,
                rules,
                admitted: match &admitted {
                    Some(Ok(a)) => Some(a),
                    _ => None,
                },
                policy,
                members: &member_wallets,
                op: &op,
                now,
                key_id: entry0,
                e0_member,
                fits: &fits_more,
            };
            let shared = match by_wallets {
                true => Some(shared_members(&ctx, e0_key, &cos_addrs, true)?),
                false => None,
            };
            // The page's keys before it prompts (`cosignKeys`): the same
            // count and check as if they had signed beside the proved ones,
            // entry 0 from its item or else `entry0Key`. `ok` only when the
            // keys added also fit, each a passkey at the draft's largest
            // proof (maxCosigners, maxWork), as admission counts them.
            let with_keys = match (by_wallets, cosign_keys.is_empty()) {
                (true, false) => {
                    let role0 = e0_key.or(entry0_key);
                    let mut more: Vec<[u8; 20]> =
                        cos_addrs.iter().chain(&cosign_keys).copied().filter(|k| Some(*k) != role0).collect();
                    more.sort();
                    more.dedup();
                    let hypo = shared_members(&ctx, role0, &more, false)?;
                    let counted: Vec<String> = member_addresses(policy)
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i < 16 && hypo.counted >> i & 1 == 1)
                        .map(|(_, a)| h(a))
                        .collect();
                    let keys: Vec<String> = cosign_keys.iter().map(|k| h(k)).collect();
                    let fits = fits_more(0, more.iter().filter(|k| !cos_addrs.contains(k)).count());
                    let verdict = match hypo.verdict {
                        J::Null => json!({ "code": J::Null, "name": J::Null, "detail": J::Null }),
                        v => v,
                    };
                    let head = json!({ "keys": keys, "counted": counted, "fits": fits });
                    joined(joined(head, verdict), json!({ "ok": hypo.ok && fits }))
                }
                _ => J::Null,
            };
            match &shared {
                // From rule version 10 the members counted: entry 0's only
                // when its own keys meet its rule.
                Some(sh) => set = sh.counted,
                None => {
                    if let Some(i) = e0_member.filter(|&i| i < 16 && has0) {
                        set |= 1 << i;
                    }
                }
            }
            // More signed than the rule needs (members who signed apart, their
            // codes joined): the smallest set that holds entry 0 and meets the
            // rule by the minimal-set rule is the one sent, the rest left out.
            let e0_bit = e0_member.filter(|&i| i < 16 && has0).map(|i| 1u16 << i);
            // From rule version 10 entry 0's member may be in before its own
            // keys meet its rule. It must count for the transaction to go,
            // so the reach figures (`helps`, `canComplete`, `fewestMore`,
            // the set chosen) count it in, and `fewestMore` adds it while it
            // is short; `signed` and `meets` read the members counted.
            let pending0 = shared.is_some() && e0_bit.is_some_and(|b| set & b == 0);
            let reach = set | e0_bit.filter(|_| pending0).unwrap_or(0);
            let chosen = match e0_bit {
                Some(b) if sets.meets(reach) && !sets.complete(reach) => {
                    smallest_complete(&sets, reach, b).unwrap_or(reach)
                }
                _ => reach,
            };
            // The members left out: those signed past the chosen set. From
            // rule version 10, once the members counted with entry 0's meet
            // the rule, also a member whose keys are here but don't count
            // (a member wallet's keys short of its own rule): step 9 would
            // refuse the whole transaction for them, 0x0212.
            let out: u16 = match &shared {
                None => set & !chosen,
                Some(sh) if e0_bit.is_some_and(|b| chosen & b != 0) && sets.complete(chosen) => sh.present & !chosen,
                Some(_) => 0,
            };
            let left_out: Vec<[u8; 20]> = member_addresses(policy)
                .into_iter()
                .enumerate()
                .filter(|(i, _)| *i < 16 && out >> i & 1 == 1)
                .map(|(_, a)| a)
                .collect();
            // Their co-signers, by key: a member's own address under rule
            // version 9; from 10 each key that counts for such a member.
            drop_keys = match by_wallets {
                false => left_out.clone(),
                true => cos_addrs
                    .iter()
                    .filter(|&k| member_of(k).is_some_and(|j| j < 16 && out >> j & 1 == 1))
                    .copied()
                    .collect(),
            };
            // From rule version 10 the verdict is step 9's over the list
            // the submit sends, without them.
            let sent = match &shared {
                Some(_) if !drop_keys.is_empty() => {
                    let rest: Vec<[u8; 20]> = cos_addrs.iter().filter(|k| !drop_keys.contains(k)).copied().collect();
                    Some(shared_members(&ctx, e0_key, &rest, false)?)
                }
                _ => None,
            };
            let members: Vec<J> = member_addresses(policy)
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    let mut m = json!({
                        "index": i,
                        "address": h(a),
                        "signed": i < 16 && set >> i & 1 == 1,
                        "helps": sets.helps(reach, i),
                        "entry0": Some(*a) == entry0,
                    });
                    if identity {
                        m["bound"] = json!(bound_to_p(a));
                    }
                    match shared.as_ref().and_then(|sh| sh.members.get(i)) {
                        Some(extra) => joined(m, extra.clone()),
                        None => m,
                    }
                })
                .collect();
            let r = json!({
                "kind": "rule",
                "class": class_name(*c),
                "tree": tree(nodes),
                "members": members,
                "entry0Member": e0_member.is_some(),
                "meets": sets.meets(set),
                "canComplete": sets.can_complete(chosen),
                "fewestMore": sets.fewest_more(chosen).map(|n| n + u32::from(pending0)),
                "leftOut": left_out.iter().map(|a| h(a)).collect::<Vec<_>>(),
                "fewest": sets.fewest(),
                "most": sets.most(),
            });
            match sent.or(shared) {
                Some(sh) => (joined(r, json!({ "verdict": sh.verdict, "withCosignKeys": with_keys })), has0 && sh.ok),
                None => (r, has0 && e0_member.is_some() && sets.complete(chosen)),
            }
        }
    };
    let (rule, complete) = match &first_needed {
        Some(n) => {
            (joined(rule, json!({ "needed": n.iter().map(|a| h(a)).collect::<Vec<_>>() })), complete && n.is_empty())
        }
        None => (rule, complete),
    };
    let complete = complete && has_joiner;
    takes.retain(|t| t.role != ROLE_COSIGNER || !drop_keys.contains(&t.addr));
    let mut cos: Vec<&Take<'_>> = takes.iter().filter(|t| t.role == ROLE_COSIGNER).collect();
    cos.sort_by_key(|t| t.addr);
    let room_of = |shape: (u8, usize, usize)| {
        let mut room = 0usize;
        while room < rules.max_cosigners && bound_with(&vec![shape; room + 1]).is_some_and(|b| b <= hd.max_work) {
            room += 1;
        }
        room
    };
    let room = room_of((1, 65, 0));
    let room_passkey = room_of((KEY_TYPE_WEBAUTHN, 64, super::draft::WEBAUTHN_DRAFT_PROOF));
    let taken: Vec<(u8, usize, usize)> = cos.iter().map(|t| t.g.shape()).collect();
    let work_ok = bound_with(&taken).is_some_and(|b| b <= hd.max_work);
    // The list a submit takes: entry 0, the joiner, then the co-signers in
    // ascending key-address order (step 8), each with its key type and,
    // for keyType 5 and 6 and a later keyType-24 entry, its proof. A
    // delegate's co-signer entry sorts by its wallet's address, as step 8
    // reads a keyType-24 entry's address. A fee mode 2 sponsor's entry 1 is
    // not in it: describe never sees that approval, so it is added
    // outside describe.
    let entry = |t: &Take<'_>| {
        let mut e = json!({ "role": t.role, "keyType": t.g.key_type, "sig": h(&t.g.sig) });
        if !t.g.proof.is_empty() {
            e["proof"] = json!(h(&t.g.proof));
        }
        e
    };
    let mut submit: Vec<J> = Vec::new();
    if let Some(t0) = takes.iter().find(|t| t.role == ROLE_SIGNER) {
        submit.push(entry(t0));
        if let Some(tj) = takes.iter().find(|t| t.role == ROLE_JOINER) {
            submit.push(entry(tj));
        }
        submit.extend(cos.iter().map(|t| entry(t)));
    }
    // The window and the nonce at the head.
    let state = if now >= hd.expires_at {
        "over"
    } else if now < hd.not_before {
        "not_yet"
    } else {
        "open"
    };
    let ns_key = if shared_acct { ZERO32 } else { hd.key_id };
    let next = if epoch_key {
        chain_exec::private_groups::group_of(s, &principal)?.map(|g| u64::from(g.epoch))
    } else if principal == ZERO32 || pr.is_some() {
        Some(chain_exec::nonce::expected(s, &principal, &ns_key, hd.nonce_lane)?)
    } else {
        None
    };
    let nonce_state = match next {
        Some(n) if n == hd.nonce => "ready",
        Some(n) if n > hd.nonce => "used",
        Some(_) => "later",
        None => "unknown",
    };
    // The fee: its limit, and who pays as the head stands.
    let size = {
        let mut t = tx.clone();
        // Check the actual entries for a rotation. Spare room for more
        // signatures is not part of the statement's fee reservation.
        t.signatures =
            if rotation.is_some() { stand(&taken) } else { stand(&vec![(1, 65, 0); room.min(rules.max_cosigners)]) };
        t.encode().map(|b| b.len() as u64).unwrap_or(0)
    };
    let payer =
        match (&rotation, epoch_key || pr.is_some() || principal == ZERO32, chain_node::read::fee_rules_of(rules)) {
            (Some(q), _, _) => super::wallet_committee::rotation_payer(q, &hd, size)?,
            (None, true, Some(fr)) => {
                let floors = crate::fees::floors(&fr);
                let base = base_fees.map_or(floors, <[(u8, u128)]>::to_vec);
                // Entry 0's key, which a shared account's fee falls back to
                // the member of from rule version 10: the signer's when its
                // signature is here, else the keyId's.
                let key0 = takes.iter().find(|t| t.role == ROLE_SIGNER).map(|t| t.addr).or(entry0);
                super::draft::fee_payer(s, rules, &fr, &base, size, &hd, &op, now, key0).unwrap_or(J::Null)
            }
            _ => J::Null,
        };
    let typed = if mixed { crate::send::mixed_typed_data(&tx, rules) } else { crate::send::review_data(&tx, rules) }
        .ok_or_else(|| bad("no typed data for this operation"))?;
    let effect = effect(s, rules, &op, &tx_id, &principal, identity, in_force.as_ref(), entry0, now, &tx.network_id)?;
    // The zero principal selects the entry wallet's record. Its
    // recovery still has to be pending at this slot (wallet::policy_cancel).
    let effect = match (&op, &wallet_rec) {
        (Op::PolicyCancel(c), Some((_, rec)))
            if form == (code::POLICY_CANCEL, 1)
                && c.kind == CANCEL_RECOVERY
                && principal == ZERO32
                && hd.key_type == 1
                && hd.fee_mode == 3
                && hd.rule_version == rules.version
                && actions
                && admission.is_null() =>
        {
            let fails = (!rec.recovery_pending(now)).then(|| Reject::field(codes::NOT_FOUND, 1, 0));
            json!({"kind":"policy_cancel","cancels":"recovery","fails":fails.map(refusal_json)})
        }
        _ => effect,
    };
    // A change its handler would refuse is never ready, whoever signed.
    let refused = effect.get("fails").is_some_and(|f| !f.is_null());
    Ok(json!({
        "txId": h32(&tx_id),
        "opType": tx.op_type,
        "opName": reg.op(tx.op_type).map(|d| d.name),
        "championFunding": super::draft::champion_funding(views, rules, &tx, size, base_fees)?,
        "opVersion": tx.op_version,
        "typedData": typed,
        "header": super::draft::header_json(&hd),
        "admission": admission,
        "principal": {
            "id": h32(&principal),
            "kind": pr.as_ref().map(|p| kind_name(p.kind)),
            "status": pr.as_ref().map(|p| status_name(p.status)),
            "handle": pr.as_ref().filter(|p| !p.handle.is_empty()).map(|p| p.handle.clone()),
        },
        "entry0": entry0.map(|a| h(&a)),
        "entry0KeyType": entry0.map(|_| hd.key_type),
        "walletPolicy": entry0.map(|_| wallet_rec.is_some()),
        "joiner": joiner.map(|a| h(&a)),
        "class": op_class.map(class_name),
        "rule": rule,
        "signatures": sig_rows,
        "complete": complete,
        "submit": submit,
        "room": room,
        "roomPasskey": room_passkey,
        "workOk": work_ok,
        "window": { "notBefore": hd.not_before.to_string(), "expiresAt": hd.expires_at.to_string(), "nowMs": now.to_string(), "state": state },
        "nonce": { "lane": hd.nonce_lane, "nonce": hd.nonce.to_string(), "next": next.map(|n| n.to_string()), "state": nonce_state },
        "fee": { "maxFee": hd.max_fee.to_string(), "maxWork": hd.max_work.to_string(), "sizeBytes": size, "payer": payer },
        "effect": effect,
        "ready": complete && admission.is_null() && !refused && state == "open" && nonce_state == "ready" && work_ok,
    }))
}

// An ordinary mixed request permits exactly one wallet signature. Read
// its vote counts from the selected head with the same eligibility and
// work checks as admission. An unavailable budget never prices as zero.
fn mixed_price(s: &State, tx: &SignedTx, op: &Op, rules: &chain_tx::Rules) -> Result<Option<u64>, ApiError> {
    let Op::MixedRequest(batch) = op else { return Ok(None) };
    match chain_exec::tx::check_mixed_for_draft(s, tx, rules, batch) {
        Ok(()) => {}
        Err(Fail::Rule(_)) => return Ok(None),
        Err(Fail::Stop(e)) => return Err(e.into()),
    }
    let p = &tx.header.principal;
    Ok(chain_tx::work::mixed_admission_bound_for(op, false, &tx.signatures, rules, false, |child| {
        chain_exec::tx::stored_for_admission(s, child, p).ok()
    }))
}

// The draft and step 9 price an admitted standing claim from the
// published terms. Read them once for all signer combinations. If any
// row is missing, keep the conservative estimate for the entire list.
fn claim_prices(s: &State, op: &Op) -> Result<Option<(u64, u64)>, ApiError> {
    let Op::Devnet(body) = op else { return Ok(None) };
    let Some(items) = body.value().as_struct().and_then(|v| v.first()).and_then(|v| v.as_list()) else {
        return Ok(None);
    };
    for item in items {
        let Some(id) = item.as_struct().and_then(|v| v.first()).and_then(|v| v.as_b32()) else {
            return Ok(None);
        };
        if !records::exists(s, &keys::st_standing_pay(&id))? {
            return Ok(None);
        }
    }
    let estimate = body.row().work() + chain_tx::standing::evidence_work(body.row().code, body.value());
    Ok(Some((estimate, chain_exec::handlers::standing::price_bound(s, op, estimate)?)))
}

/// What a record of a transaction in a block adds for rule version 9's
/// types (node-ui rules.js `ruleRecordLines`, once the explorer's decode
/// registry carries it): each signature entry's role and the address it
/// recovers to over txId (null for one that doesn't, or a session key's),
/// and for the four policy operations what they name: the policy as
/// [`policy_json`] gives it, a new shared account's id, the kind a cancel
/// cancels. Null fields for any other operation.
pub fn tx_details(tx: &SignedTx) -> J {
    let Ok(tx_id) = tx.tx_id() else { return J::Null };
    let signers: Vec<J> = tx
        .signatures
        .iter()
        .map(|e| {
            let addr = match e.key_type {
                1 => <&[u8; 65]>::try_from(e.sig.as_slice())
                    .ok()
                    .filter(|s| sig::check_secp256k1_encoding(s).is_ok())
                    .and_then(|s| Native.recover_secp256k1(&tx_id, s).ok()),
                // Rule version 9's wallet keys: the key address their proof
                // carries, where the signature proves over txId.
                KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => {
                    sig::wallet_signer(&Native, &tx_id, e.key_type, &e.sig, &e.proof).ok()
                }
                _ => None,
            };
            json!({ "role": e.role, "keyType": e.key_type, "address": addr.map(|a| h(&a)) })
        })
        .collect();
    let fields = match Op::from_value(tx.op_type, &tx.body) {
        Some(Op::PolicySet(p)) | Some(Op::RecoveryStart(p)) => json!({ "policy": policy_json(&p, None) }),
        Some(Op::SharedCreate(p)) => json!({
            "account": h32(&chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PRINCIPAL)),
            "policy": policy_json(&p, None),
        }),
        Some(Op::PolicyCancel(c)) => json!({
            "cancels": match c.kind {
                CANCEL_WEAKENING => "weakening",
                CANCEL_RECOVERY => "recovery",
                CANCEL_PROPOSAL => "proposal",
                _ => "other",
            },
        }),
        _ => J::Null,
    };
    json!({ "signers": signers, "fields": fields })
}

/// The smallest subset of `set` that holds `must` and meets the rule by the
/// minimal-set rule.
fn smallest_complete(sets: &Sets, set: u16, must: u16) -> Option<u16> {
    let mut best: Option<u16> = None;
    let mut x = set;
    loop {
        if x & must == must && sets.complete(x) && best.is_none_or(|b| x.count_ones() < b.count_ones()) {
            best = Some(x);
        }
        if x == 0 {
            break;
        }
        x = (x - 1) & set;
    }
    best
}

/// Whether a later item's signer has signed already (step 8): its key
/// address among `seen`, or its P-256 key among `seen_q`. Rule version 19's
/// one-entry rule also reads the delegates' keys so far, `keys`
/// (`wallet_delegates::OneEntry`). It counts the item's address or its own
/// delegate's key among them, and its delegate's key among the addresses.
fn signed_before(seen: &[[u8; 20]], seen_q: &[[u8; 33]], keys: &[[u8; 20]], a: &[u8; 20], g: &Gathered) -> bool {
    seen.contains(a)
        || g.q.is_some_and(|q| seen_q.contains(&q))
        || keys.contains(a)
        || g.key.is_some_and(|d| keys.contains(&d) || seen.contains(&d))
}

fn problem(c: u16) -> &'static str {
    match c {
        codes::NONCANONICAL_SIGNATURE => "noncanonical",
        codes::KEY_NOT_BOUND => "not_delegate",
        codes::KEY_TYPE_NOT_ALLOWED => "key_type",
        codes::WEBAUTHN_CLIENT_DATA => "client_data",
        codes::WEBAUTHN_FLAGS => "flags",
        codes::KEY_DESC => "key_desc",
        _ => "bad",
    }
}

/// What describe needs to judge a wallet W with a policy at entry 0.
struct WalletCtx<'a> {
    s: &'a State,
    rules: &'a chain_tx::rules::Rules,
    /// The request's transaction through steps 1 to 6 with stand-in
    /// signatures, when it passes them.
    admitted: Option<&'a envelope::Admitted>,
    wallet: &'a ([u8; 20], WalletRecord),
    /// The co-signers' key addresses, ascending.
    cos: &'a [[u8; 20]],
    op: &'a Op,
    principal: B32,
    pr: Option<&'a Principal>,
    now: u64,
    /// The pool's base fees, which step 9's fee step prices at (the
    /// floors without them), as a draft prices them.
    base_fees: Option<&'a [(u8, u128)]>,
    /// The same transaction with the co-signers' stand-in entries too, as
    /// a submit of these signatures sends it, when it passes steps 1 to 6:
    /// the length step 9's fee step prices.
    sized: Option<&'a envelope::Admitted>,
    /// Describe's work bound over those signatures (`bound_with`), which
    /// step 9 hands its fee coverage as the block's `least`.
    bound: Option<u64>,
}

// The original principal-alone check doesn't know about the additional
// shared operations. Use the same signer decision
// as admission, with the exact gathered keys and the sized transaction.
// A missing context or an unrecognized authority never grants approval.
fn shared_member(c: &WalletCtx<'_>, pr: &Principal, a: &envelope::Admitted, first: [u8; 20]) -> Result<(), Fail> {
    use chain_exec::{cosign, signer::Signer};
    let ctx = cosign::context(c.s, c.rules, a, pr, c.cos, &[], c.now)?;
    match cosign::resolve(c.s, c.rules, a, pr, ctx.as_ref(), Some(first), c.cos, &[])? {
        Some((Signer::Member { address }, step)) if step.shared && address == c.wallet.0 => Ok(()),
        _ => Err(Fail::Rule(Reject::header(codes::KEY_NOT_BOUND, 2))),
    }
}

/// `rule` for a wallet W with a policy in force at entry 0 (kind
/// `wallet`), and whether it is met. W's own rules govern whatever the
/// principal (B5; chain-exec `tx::admit_signed_at`, `wallet::admit`).
/// Step 9 runs in stages, and each stage has its own field:
/// - `class`, the class for the operation as step 9 reads it
///   (`wallet_op_in` under the rule set, with the Escrow an escrow
///   operation's class reads as step 9 reads it under the rule set,
///   `wallet::escrow_facts_in`): from rule version 18 an Escrow that
///   doesn't decode leaves the class unread, null, and `verdict` carries
///   step 9's refusal, 0x0219; before it such an Escrow is an error here,
///   as step 9 stops the block. And `members`, each a key address;
/// - `verdict`, W's own rules over entry 0's key and the co-signers, null
///   until entry 0 has signed; `entry0Alone` the same for the key the page
///   means to sign with. That is chain-exec's `wallet::judge`, which takes
///   `maxFee` off a payment's spendable only when the account may be
///   charged the fee (`fees::sponsor::account_may_pay`). Neither carries
///   the identity's refusal or a refusal of the fee step;
/// - `principalAlone`, for a principal, its own signer check with W as its
///   one signer and no co-signer, as `wallet::admit` runs it;
/// - `feeStep`, the rest of step 9 over the same signatures as `verdict`,
///   as a draft runs it (`fees::sponsor::draft_checks`): the sponsor's
///   checks, fee coverage (0x0305), and the money checks on the account,
///   the daily fee allowances (0x0214) and everydayReserve after `worst()`
///   (0x0217 naming header field 13). Not the answer's `fee`, which gives
///   the header's limits and who pays. It prices the transaction as a
///   submit of these signatures sends it, with describe's own work bound,
///   at the pool's base fees, or the floors without them: a guide, since
///   the block decides at its own base fees. Null when step 9 stops before
///   it: the transaction as a submit of these signatures sends it doesn't
///   pass steps 1 to 6 (the co-signers' entries can fail there where the
///   transaction without them passes), entry 0 hasn't signed, or `verdict`
///   or `principalAlone` refuses. `complete` and `ready` don't read it.
///   The work bound decides fee coverage only for an IDENTITY_KEEP or
///   IDENTITY_LEAVE, whether its fee is due; no rule version with wallet
///   policies runs those, and W's rules give them no class, so `verdict`
///   refuses them first;
/// - `everyday`, an EVERYDAY payment's bucket and spendable balance, as
///   judge reads them: the spendable null until the transaction passes
///   steps 1 to 6, since whether `maxFee` comes off is step 9's to say.
///
/// In fee mode 2 the sponsor's entry is a stand-in: describe never sees or
/// checks the sponsor's approval, which a mode 2 answer needs beside it.
fn wallet_rule(
    c: &WalletCtx<'_>,
    e0_key: Option<[u8; 20]>,
    entry0_key: Option<[u8; 20]>,
) -> Result<(J, bool), ApiError> {
    let (w, rec) = c.wallet;
    let pol = &rec.policy;
    // W's class from the Escrow step 9 reads under the rule set: one that
    // doesn't decode leaves it unread (`judge` refuses it 0x0219 below).
    let escrow = match chain_exec::wallet::escrow_facts_in(c.s, c.rules, c.op, w) {
        Ok(e) => Some(e),
        Err(Fail::Rule(_)) => None,
        Err(Fail::Stop(e)) => return Err(e.into()),
    };
    let wop = escrow.and_then(|e| wr::wallet_op_in(c.op, c.now, c.rules, e));
    let class = match escrow {
        Some(_) => json!(wop.map_or("none", wallet_class_name)),
        None => J::Null,
    };
    // Step 9's fee step, read only for a transaction steps 1 to 6 admit:
    // the rule set's fee rules at the pool's base fees, or the floors.
    let fee_rules = match c.admitted {
        Some(_) => Some(chain_node::read::fee_rules_of(c.rules).ok_or_else(|| ApiError::unavailable("no fee rules"))?),
        None => None,
    };
    let block = fee_rules.as_ref().map(|fr| chain_exec::fees::BlockFees {
        fee_rules: fr,
        base_fees: c.base_fees.map_or_else(|| crate::fees::floors(fr), <[(u8, u128)]>::to_vec),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    });
    // Whether the account may be charged the fee, as the block's step 9
    // reads it before its judgement (P61 1.34): fee mode 3 yes, mode 2
    // never, mode 1 unless its allowance pays the failure, priced at the
    // length a submit sends.
    let may_pay = match (c.sized.or(c.admitted), &block) {
        (Some(a), Some(b)) => {
            let step = chain_exec::fees::FeeStep::new(b, false, c.rules);
            match chain_exec::fees::sponsor::account_may_pay(c.s, a, &step, c.now) {
                Ok(m) => Some(m),
                // Never taken: account_may_pay refuses nothing, since it
                // reads an allowance step 9 would refuse as paying nothing.
                // `Fail` has the arm; W paying is the stricter reading.
                Err(Fail::Rule(_)) => Some(true),
                Err(Fail::Stop(e)) => return Err(e.into()),
            }
        }
        _ => None,
    };
    let signers_with = |key: [u8; 20]| -> Vec<[u8; 20]> { std::iter::once(key).chain(c.cos.iter().copied()).collect() };
    // W's own judgement, and the members of a new policy that still need
    // a NEW_SIGNER entry (`WalletStep::needed`): describe carries none, so
    // such a change is never complete here; its handler would refuse it
    // 0x2206 MEMBER_UNPROVEN, charged.
    type Judged = Option<Result<(wr::Verdict, Vec<[u8; 20]>), Reject>>;
    let judge = |key: [u8; 20]| -> Result<Judged, ApiError> {
        let (Some(a), Some(may_pay)) = (c.admitted, may_pay) else { return Ok(None) };
        match chain_exec::wallet::judge(c.s, c.rules, a, c.wallet, &signers_with(key), &[], c.now, may_pay) {
            Ok(step) => Ok(step.verdict.map(|v| Ok((v, step.needed)))),
            Err(Fail::Rule(r)) => Ok(Some(Err(r))),
            Err(Fail::Stop(e)) => Err(e.into()),
        }
    };
    let refusal = |r: &Reject| json!({ "ok": false, "code": format!("0x{:04x}", r.code), "name": codes::name(r.code), "detail": r.detail });
    let passed = || json!({ "ok": true, "code": J::Null, "name": J::Null, "detail": J::Null });
    let verdict = match e0_key {
        Some(k) => judge(k)?,
        None => None,
    };
    let (verdict_json, path) = match &verdict {
        Some(Ok((v, _))) => (passed(), json!(path_name(v.path))),
        Some(Err(r)) => (refusal(r), J::Null),
        None => (J::Null, J::Null),
    };
    let needed: Vec<[u8; 20]> = match &verdict {
        Some(Ok((_, n))) => n.clone(),
        _ => Vec::new(),
    };
    let entry0_alone = match entry0_key {
        None => J::Null,
        Some(k) if pol.member_index(&k).is_none() => json!({ "key": h(&k), "ok": false, "problem": "not_member" }),
        Some(k) => match judge(k)? {
            // It completes the change only when no NEW_SIGNER entry is
            // still needed.
            Some(Ok((v, n))) => {
                let done = if n.is_empty() {
                    passed()
                } else {
                    json!({ "ok": false, "code": J::Null, "name": J::Null, "detail": J::Null })
                };
                let needed: Vec<String> = n.iter().map(|a| h(a)).collect();
                joined(json!({ "key": h(&k), "path": path_name(v.path), "needed": needed }), done)
            }
            Some(Err(r)) => joined(json!({ "key": h(&k), "path": J::Null, "needed": [] }), refusal(&r)),
            None => J::Null,
        },
    };
    let everyday = match wop {
        Some(WalletOp::Payment { .. }) if pol.rule(class::EVERYDAY).is_some() => {
            let bucket = chain_exec::wallet::bucket_in(c.s, c.rules, w).map_err(super::draft::wallet_read_error)?;
            let left = bucket.left(pol.daily_limit, c.now);
            let balance =
                chain_exec::money::balance(c.s, HolderKind::Address, &address_word(w), &c.rules.currency_asset)?;
            // Use the wallet's available balance: maxFee off only when W may pay the fee.
            let spendable = match (c.admitted, may_pay) {
                (Some(a), Some(may_pay)) => {
                    let fee = if may_pay { a.tx.header.max_fee } else { 0 };
                    json!(balance.saturating_sub(fee).saturating_sub(c.rules.everyday_reserve).to_string())
                }
                _ => J::Null,
            };
            json!({
                "dailyLimit": pol.daily_limit.to_string(),
                "left": left.to_string(),
                "spendable": spendable,
            })
        }
        _ => J::Null,
    };
    let principal_alone = match (c.pr, c.admitted) {
        (Some(pr), Some(a)) => {
            let r = chain_exec::signer::with_account_in(c.s, c.rules, &c.principal, pr, c.now, |account, pending| {
                let leaving = c.rules.identity_policies() && envelope::self_removal_governed(a, account, pending);
                envelope::check_signers_governed_in(a, &[], account, leaving, c.rules.ptdh_classes())
            });
            let r = match (&r, c.sized, e0_key) {
                (Err(Fail::Rule(e)), Some(sized), Some(first))
                    if *e == Reject::header(codes::KEY_NOT_BOUND, 2)
                        && pr.kind == Principal::SHARED
                        && chain_tx::actions::active(c.rules)
                        && chain_tx::beyond::DIRECT.contains(&sized.tx.op_type)
                        && sized.shared_account_allowed_in(c.rules) =>
                {
                    shared_member(c, pr, sized, first)
                }
                _ => r.map(|_| ()),
            };
            match r {
                Ok(_) => passed(),
                Err(Fail::Rule(r)) => refusal(&r),
                Err(Fail::Stop(e)) => return Err(e.into()),
            }
        }
        _ => J::Null,
    };
    // The rest of step 9 over the verdict's signatures, once its signer
    // checks pass, as a draft runs it: the sponsor's checks, fee coverage
    // and the money checks on the account.
    let fee_step = match (&verdict, e0_key, c.sized, &block, c.bound) {
        (Some(Ok(_)), Some(k), Some(a), Some(b), Some(bound)) if principal_alone.get("ok") != Some(&json!(false)) => {
            match chain_exec::fees::sponsor::draft_checks(c.s, a, b, c.rules, bound, &signers_with(k), &[], c.now) {
                Ok(_) => passed(),
                Err(Fail::Rule(r)) => refusal(&r),
                Err(Fail::Stop(e)) => return Err(e.into()),
            }
        }
        _ => J::Null,
    };
    let signed: Vec<[u8; 20]> = e0_key.into_iter().chain(c.cos.iter().copied()).collect();
    let members: Vec<J> = member_addresses(&pol.policy)
        .iter()
        .enumerate()
        .map(|(i, a)| {
            json!({
                "index": i,
                "address": h(a),
                "helper": pol.policy.members[i].kind == shared::MEMBER_HELPER,
                "signed": signed.contains(a),
                "entry0": Some(*a) == e0_key,
            })
        })
        .collect();
    let ok = matches!(verdict, Some(Ok(_)))
        && needed.is_empty()
        && (principal_alone.is_null() || principal_alone["ok"] == json!(true));
    let r = json!({
        "kind": "wallet",
        "wallet": h(w),
        "class": class,
        "members": members,
        "verdict": verdict_json,
        "path": path,
        "needed": needed.iter().map(|a| h(a)).collect::<Vec<_>>(),
        "entry0Alone": entry0_alone,
        "everyday": everyday,
        "principalAlone": principal_alone,
        "feeStep": fee_step,
    });
    Ok((r, ok))
}

/// What describe needs to count a shared account's members through their
/// own wallets from rule version 10.
struct SharedCtx<'a> {
    s: &'a State,
    rules: &'a chain_tx::rules::Rules,
    /// The request's transaction through steps 1 to 6 with stand-in
    /// signatures, when it passes them.
    admitted: Option<&'a envelope::Admitted>,
    policy: &'a Policy,
    members: &'a [MemberWallet<'a>],
    op: &'a Op,
    now: u64,
    /// keyId's address: a member's, or a key of the member it counts for.
    key_id: Option<[u8; 20]>,
    /// The member entry 0 signs for (step 9's binding to keyId), which
    /// signs first.
    e0_member: Option<usize>,
    /// Whether this many more co-signers, keyType 1 and passkeys at the
    /// draft's largest proof, fit beside those in: maxCosigners and the
    /// header's maxWork.
    fits: &'a dyn Fn(usize, usize) -> bool,
}

/// A shared account's members as rule version 10's step 9 counts them.
struct SharedMembers {
    /// Per member, in the policy's order: `wallet`, `locked`, `keys`, `met`,
    /// `refused`, `needs`, `needsMore` and `fits`.
    members: Vec<J>,
    /// The members counted, bit by bit.
    counted: u16,
    /// The members any key counts for, counted or not.
    present: u16,
    /// Execution's own check (`signer::check_shared`): passed, or its
    /// refusal; null until entry 0 has signed.
    verdict: J,
    ok: bool,
}

/// How many of a member's key sets (`needs`) describe lists; `needsMore`
/// says when it has more.
const NEEDS_LISTED: usize = 16;

/// Whether each subset of `own` meets a rule by the minimal-set rule
/// (`shared::minimal_set_ok`: it holds, and fails without any one key),
/// indexed by the subset itself, which is never past `own`: one
/// evaluation per subset, as `Sets` reads a shared account's rule. All
/// false for a class with no rule, as `WalletPolicy::meets_minimal` reads
/// it.
fn minimal_within(nodes: Option<&[PolicyNode]>, own: u16) -> Vec<bool> {
    let size = usize::from(own) + 1;
    let Some(nodes) = nodes else { return vec![false; size] };
    let mut sat = vec![false; size];
    let mut x = own;
    loop {
        sat[usize::from(x)] = shared::evaluate(nodes, x, None);
        if x == 0 {
            break;
        }
        x = (x - 1) & own;
    }
    (0..size)
        .map(|i| {
            let x = i as u16;
            x & !own == 0 && sat[i] && (0..16u32).filter(|b| x >> b & 1 == 1).all(|b| !sat[usize::from(x & !(1 << b))])
        })
        .collect()
}

/// The key sets a member with a wallet policy may sign for its class of
/// the operation, bit i for its policy's member i: every set of the keys
/// in `own` that chain-tx's `member_minimal` takes (the function step 9
/// judges it by), with the wallet's lock as it stands. `own` is the keys
/// `shared_key_members` counts for this member, so a HELPER's only on
/// `HELPER_OPS` before rule version 13 and never from it, and never one
/// that is a plain member's address or that an earlier member's wallet
/// policy names. Smallest first, then in the policy's member order. Empty
/// for a class the member's table doesn't give.
pub(super) fn needs_of(wp: &wr::WalletPolicy, class: Option<u8>, locked: bool, own: u16) -> Vec<u16> {
    let Some(cl) = class else { return Vec::new() };
    let of = |c: u8| minimal_within(wp.rule(c), own);
    let ok: Vec<bool> = match cl {
        class::EVERYDAY if locked => of(class::MONEY),
        class::EVERYDAY => of(class::MONEY).into_iter().zip(of(class::EVERYDAY)).map(|(m, e)| m || e).collect(),
        class::STOP => of(wp.stop_class()),
        c => of(c),
    };
    let mut sets: Vec<u16> = (1..ok.len()).filter(|&x| ok[x]).map(|x| x as u16).collect();
    // Of two sets of one size, the one whose lowest differing member comes
    // first: its bits reversed are the larger.
    sets.sort_unstable_by_key(|x| (x.count_ones(), std::cmp::Reverse(x.reverse_bits())));
    sets
}

/// Rule version 10's count of a shared account's signers, as step 9 makes
/// it (chain-tx `envelope::check_shared_signers`, through chain-exec
/// `signer::check_shared`), over entry 0's key `e0_key` and the
/// co-signers' `cos`, ascending:
/// - each key counts for the member `shared_key_members` gives it: a
///   plain member's own address, else the first member whose wallet
///   policy names it;
/// - a ruled member counts when its keys meet its own rule for its class
///   of the operation (`wallet_class`, `member_minimal`); a member whose
///   table gives the operation no class is refused 0x0212 whatever signs
///   (`refused`), as step 9 refuses it, never judged by a class describe
///   picks;
/// - with `full`, each ruled member's `needs` (`needs_of`, the first
///   `NEEDS_LISTED`) and whether the fewest of its keys any of them still
///   lacks fit this transaction (`fits`); for entry 0's member, once its
///   key is fixed, only the sets that hold that key;
/// - the verdict is execution's own check.
fn shared_members(
    c: &SharedCtx<'_>,
    e0_key: Option<[u8; 20]>,
    cos: &[[u8; 20]],
    full: bool,
) -> Result<SharedMembers, ApiError> {
    let keys: Vec<[u8; 20]> = e0_key.into_iter().chain(cos.iter().copied()).collect();
    let op_type = c.op.code();
    let assigned = envelope::shared_key_members(c.policy, c.members, &keys, op_type, c.rules);
    let wclass = envelope::wallet_class(c.op, c.now, &c.rules.currency_asset);
    let mut counted = 0u16;
    let mut present = 0u16;
    let members: Vec<J> = (0..c.policy.members.len())
        .map(|j| {
            let mine: Vec<[u8; 20]> =
                keys.iter().zip(&assigned).filter(|(_, a)| **a == Some(j)).map(|(k, _)| *k).collect();
            // The member signs first when keyId binds entry 0 to it and
            // entry 0 hasn't signed yet.
            let first = e0_key.is_none() && c.e0_member == Some(j);
            let (wallet, locked, met, refused, needs, more, fits) = match c.members.get(j) {
                Some(MemberWallet::Ruled { policy: wp, locked }) => {
                    let met = match (mine.is_empty(), wclass) {
                        (true, _) => J::Null,
                        (false, Some(cl)) => json!(envelope::member_minimal(wp, cl, wp.set_of(&mine), *locked)),
                        (false, None) => json!(false),
                    };
                    let refused = match wclass {
                        Some(_) => J::Null,
                        None => wr::class_or_refused(None).err().map_or(J::Null, refusal_json),
                    };
                    let (needs, more, fits) = match full {
                        true => {
                            // The member's keys that count for it here.
                            let wkeys = member_addresses(&wp.policy);
                            let wk: Vec<[u8; 20]> = wkeys.iter().take(16).copied().collect();
                            let own = envelope::shared_key_members(c.policy, c.members, &wk, op_type, c.rules)
                                .iter()
                                .enumerate()
                                .filter(|(i, m)| **m == Some(j) && word_address(&wp.policy.members[*i].id).is_some())
                                .fold(0u16, |s, (i, _)| s | 1 << i);
                            // Entry 0's key, once it has signed for this
                            // member or keyId is one of its keys: it always
                            // counts for the member, so only the sets that
                            // hold it can be sent (any other, with it added,
                            // isn't minimal: 0x0212). A keyId that is the
                            // member's address names one key of the set as
                            // entry 0 instead, no co-signer.
                            let fixed = match e0_key {
                                Some(k) if assigned.first() == Some(&Some(j)) => wp.member_index(&k),
                                Some(_) => None,
                                None if first => c
                                    .key_id
                                    .filter(|k| c.policy.member_index(k).is_none())
                                    .and_then(|k| wp.member_index(&k)),
                                None => None,
                            }
                            .filter(|&i| i < 16 && own >> i & 1 == 1);
                            let sets: Vec<u16> = needs_of(wp, wclass, *locked, own)
                                .into_iter()
                                .filter(|x| fixed.is_none_or(|i| x >> i & 1 == 1))
                                .collect();
                            let have = wp.set_of(&mine) | fixed.map_or(0u16, |i| 1 << i);
                            let entry0 = usize::from(first && fixed.is_none());
                            let fewest = sets.iter().map(|x| (x & !have).count_ones() as usize).min();
                            let fits = fewest.is_some_and(|m| (c.fits)(0, m.saturating_sub(entry0)));
                            let listed: Vec<Vec<String>> = sets
                                .iter()
                                .take(NEEDS_LISTED)
                                .map(|x| (0..16).filter(|i| x >> i & 1 == 1).map(|i| h(&wkeys[i])).collect())
                                .collect();
                            (json!(listed), json!(sets.len() > NEEDS_LISTED), json!(fits))
                        }
                        false => (J::Null, J::Null, J::Null),
                    };
                    ("ruled", json!(locked), met, refused, needs, more, fits)
                }
                _ => {
                    let fits = match full {
                        true => json!(!mine.is_empty() || first || (c.fits)(1, 0)),
                        false => J::Null,
                    };
                    ("plain", J::Null, J::Null, J::Null, J::Null, J::Null, fits)
                }
            };
            if !mine.is_empty() && j < 16 {
                present |= 1 << j;
                if wallet == "plain" || met == json!(true) {
                    counted |= 1 << j;
                }
            }
            json!({
                "wallet": wallet,
                "locked": locked,
                "keys": mine.iter().map(|k| h(k)).collect::<Vec<_>>(),
                "met": met,
                "refused": refused,
                "needs": needs,
                "needsMore": more,
                "fits": fits,
            })
        })
        .collect();
    let (verdict, ok) = match (c.admitted, e0_key) {
        (Some(a), Some(_)) => match chain_exec::signer::check_shared(c.s, c.rules, a, e0_key, c.now, cos) {
            Ok(_) => (json!({ "ok": true, "code": J::Null, "name": J::Null, "detail": J::Null }), true),
            Err(Fail::Rule(r)) => (joined(json!({ "ok": false }), refusal_json(r)), false),
            Err(Fail::Stop(e)) => return Err(e.into()),
        },
        _ => (J::Null, false),
    };
    Ok(SharedMembers { members, counted, present, verdict, ok })
}

/// A wallet's class for an operation (`wallet_rules::WalletOp`), by word.
fn wallet_class_name(w: WalletOp) -> &'static str {
    match w {
        WalletOp::Everyday => "everyday",
        WalletOp::Payment { .. } => "payment",
        WalletOp::Money => "money",
        WalletOp::Policy => "policy",
        WalletOp::Recovery => "recovery",
        WalletOp::Stop => "stop",
        WalletOp::Lock => "lock",
        WalletOp::Unlock => "unlock",
        WalletOp::Revoke => "revoke",
        WalletOp::Approve { .. } => "approve",
    }
}

/// The way a wallet's judgement admits it (`wallet_rules::Path`), by word.
fn path_name(p: Path) -> &'static str {
    match p {
        Path::Everyday => "everyday",
        Path::Money => "money",
        Path::Policy => "policy",
        Path::Recovery(_) => "recovery",
        Path::Stop => "stop",
        Path::SoloStop => "soloStop",
        Path::Lock { .. } => "lock",
        Path::Unlock => "unlock",
        Path::Revoke => "revoke",
        Path::Approve => "approve",
    }
}

/// `a`'s fields, then `b`'s, for two JSON objects.
fn joined(a: J, b: J) -> J {
    match (a, b) {
        (J::Object(mut x), J::Object(y)) => {
            x.extend(y);
            J::Object(x)
        }
        (a, _) => a,
    }
}

fn refusal_json(r: Reject) -> J {
    json!({ "code": format!("0x{:04x}", r.code), "name": codes::name(r.code), "detail": r.detail })
}

/// What the operation would do, as the head stands, for the four policy
/// operations and a removal under rules: when a change applies, the
/// refusal the handler would give, a new shared account's id, and the
/// policy the body names, as JSON.
#[allow(clippy::too_many_arguments)]
fn effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    op: &Op,
    tx_id: &B32,
    principal: &B32,
    identity: bool,
    in_force: Option<&chain_exec::policy::InForce>,
    signer: Option<[u8; 20]>,
    now: u64,
    network_id: &B32,
) -> Result<J, ApiError> {
    if let Some((does, _)) = rule_change_effect(s, rules, op, principal, identity, in_force, now)? {
        return Ok(does);
    }
    let bound_to_p = |a: &[u8; 20]| chain_exec::policy::bound_to(s, a).ok().flatten() == Some(*principal);
    let bound: Option<&AddressTest<'_>> = if identity { Some(&bound_to_p) } else { None };
    let pending = match chain_exec::policy::record(s, principal).map_err(read_error)? {
        Some(r) => chain_exec::policy::settled(r, now).map_err(read_error)?.pending,
        None => None,
    };
    Ok(match op {
        // A new shared account's members, made by an identity's wallet, are
        // anyone's.
        Op::SharedCreate(p) => json!({
            "kind": "shared_create",
            "account": h32(&chain_tx::ids::object_id(tx_id, 0, chain_tx::ids::kind::PRINCIPAL)),
            "policy": policy_json(p, None),
            "fails": members_fault(s, p, None, None)?.map(refusal_json),
        }),
        Op::IdentityRemove(r) => {
            // The unbinding rule (rule version 9): a member's removal makes
            // the rules ALL over the members still bound.
            let after = in_force.and_then(|f| {
                f.policy.member_index(&r.wallet).map(|_| f.policy.reduced(|a| *a != r.wallet && bound_to_p(a)))
            });
            json!({
                "kind": "identity_remove",
                "wallet": h(&r.wallet),
                "rulesAfter": match after {
                    None => J::Null,
                    Some(None) => json!("none"),
                    Some(Some(p)) => policy_json(&p, bound),
                },
                "dropsWaiting": pending.as_ref().is_some_and(|p| p.policy.member_index(&r.wallet).is_some()),
            })
        }
        Op::BalanceTransfer(t) => json!({
            "kind": "transfer",
            "asset": h32(&t.asset_id),
            "currency": t.asset_id == rules.currency_asset,
            "amount": t.amount.to_string(),
            "recipientKind": t.recipient_kind,
            "recipient": h32(&t.recipient),
        }),
        Op::ProposalCreate(o) => proposal_create_effect(s, o, tx_id, now)?,
        Op::ProposalApprove(o) => proposal_approve_effect(s, rules, o, now, network_id)?,
        Op::ProposalApprove3(o) => proposal_approve3_effect(s, rules, o, signer, now)?,
        Op::ProposalExecute(o) => json!({ "kind": "proposal_execute", "proposal": h32(&o.proposal_id) }),
        Op::ProposalCreate2(o) => proposal_create2_effect(s, rules, o, tx_id, signer, now)?,
        Op::ProposalExecute3(o) => proposal_execute3_effect(s, rules, o, now, network_id)?,
        _ => J::Null,
    })
}

/// The members' checks of policy `p`, in list order, as the handler runs
/// them: with `bound`, each member must be the identity's wallet (0x220E);
/// then each member `old` doesn't have must have signed once (0x2206).
/// Field 2 and the member's position.
fn members_fault(
    s: &State,
    p: &Policy,
    old: Option<&Policy>,
    bound: Option<&AddressTest<'_>>,
) -> Result<Option<Reject>, ApiError> {
    for (i, m) in p.members.iter().enumerate() {
        let Some(a) = word_address(&m.id) else { continue };
        let at = i as u32 + 1;
        if bound.is_some_and(|is_bound| !is_bound(&a)) {
            return Ok(Some(Reject::field(codes::MEMBER_NOT_BOUND, 2, at)));
        }
        let fresh = old.is_none_or(|o| o.member_index(&a).is_none());
        if fresh && !proven(s, &a)? {
            return Ok(Some(Reject::field(codes::MEMBER_UNPROVEN, 2, at)));
        }
    }
    Ok(None)
}

/// A change of rules, a recovery or a stop of `account`'s rules, as its
/// handler runs it at `now` with `in_force` the policy in force: what it
/// does, as JSON with the refusal in `fails`, and that refusal. When
/// `identity`, the account is an identity, whose members must be its own
/// wallets and whose rules take the direct nodes only; else a shared
/// account, as an executed proposal runs the change. `None` for any other
/// operation, before anything is read.
fn rule_change_effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    op: &Op,
    account: &B32,
    identity: bool,
    in_force: Option<&chain_exec::policy::InForce>,
    now: u64,
) -> Result<Option<(J, Option<Reject>)>, ApiError> {
    if !matches!(op, Op::PolicySet(_) | Op::RecoveryStart(_) | Op::PolicyCancel(_)) {
        return Ok(None);
    }
    let bound_to_a = |a: &[u8; 20]| chain_exec::policy::bound_to(s, a).ok().flatten() == Some(*account);
    let bound: Option<&AddressTest<'_>> = if identity { Some(&bound_to_a) } else { None };
    let pending = match chain_exec::policy::record(s, account).map_err(read_error)? {
        Some(r) => chain_exec::policy::settled(r, now).map_err(read_error)?.pending,
        None => None,
    };
    let waits = |k: u8| pending.as_ref().is_some_and(|p| p.is(k));
    use chain_exec::typed::PendingPolicy as P;
    let old = in_force.map(|f| &f.policy);
    let direct = |p: &Policy| if identity { p.check_direct_only().err() } else { None };
    Ok(Some(match op {
        Op::PolicySet(p) => {
            let (at_once, blocked) = match in_force {
                None => (true, None),
                Some(f) => {
                    let strong = chain_exec::policy::strengthening(&f.policy, p).strengthens;
                    (strong, (!strong && waits(P::RECOVERY)).then(|| Reject::new(codes::RECOVERY_PENDING)))
                }
            };
            let fails = members_fault(s, p, old, bound)?.or(direct(p)).or(blocked);
            let does = json!({
                "kind": "policy_set",
                "first": in_force.is_none(),
                "atOnce": at_once,
                "appliesAtMs": if at_once { J::Null } else { json!(now.saturating_add(rules.policy_delay_ms).to_string()) },
                "delayMs": rules.policy_delay_ms.to_string(),
                "replacesWaiting": !at_once && waits(P::WEAKENING),
                "dropsWaiting": at_once && waits(P::WEAKENING),
                "policy": policy_json(p, bound),
                "fails": fails.map(refusal_json),
            });
            (does, fails)
        }
        Op::RecoveryStart(p) => {
            let blocked = waits(P::WEAKENING).then(|| Reject::new(codes::WEAKENING_PENDING));
            let fails = members_fault(s, p, old, bound)?.or(direct(p)).or(blocked);
            let does = json!({
                "kind": "recovery_start",
                "appliesAtMs": now.saturating_add(rules.recovery_delay_ms).to_string(),
                "delayMs": rules.recovery_delay_ms.to_string(),
                "replacesWaiting": waits(P::RECOVERY),
                "policy": policy_json(p, bound),
                "fails": fails.map(refusal_json),
            });
            (does, fails)
        }
        Op::PolicyCancel(c) => {
            let kind = match c.kind {
                CANCEL_WEAKENING => "weakening",
                CANCEL_RECOVERY => "recovery",
                CANCEL_PROPOSAL => "proposal",
                _ => "other",
            };
            let there = match c.kind {
                CANCEL_WEAKENING => waits(P::WEAKENING),
                CANCEL_RECOVERY => waits(P::RECOVERY),
                _ => false,
            };
            let fails = (!there).then(|| Reject::field(codes::NOT_FOUND, 1, 0));
            (json!({ "kind": "policy_cancel", "cancels": kind, "fails": fails.map(refusal_json) }), fails)
        }
        _ => return Ok(None),
    }))
}

/// PROPOSAL_CREATE at opVersion 2's effect (rule version 15, proposed): the
/// proposal it makes (its id from the txId), the shared account, and the
/// pair and its action as the proposal's read shows them (a payment's
/// fields, a rule change's policy in full, a stop's kind and proposalId);
/// and the handler's checks 1 and 2: the account is a shared account with
/// a policy (0x1002, field 1), a recovery's has a RECOVERY rule (0x220D,
/// field 3), and a payment's MONEY rule is a proposal-mode rule (0x220A,
/// field 1). S's record is read as the handler reads it (`s_strict`); one
/// that can't be S's answers 422 `unreadable_rules`, as every read of a
/// schemaVersion 2 proposal's S does, where the handler fails 0x1002. For
/// a change of rules, a recovery and a stop, checks 3, 5 and 6 at `now`,
/// the block's time: expiresAt after it (0x100E, field 2) and at most
/// maxProposalMs ahead (0x1006, field 2); the signer a member of S's
/// policy (0x220B); and no proposal of the signer's own open under that
/// policy (0x2207). Check 4, the TDH day, is the handler's, and so are a
/// payment's checks 3 to 6, whose creator's standing needs weights.
fn proposal_create2_effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    o: &chain_tx::proposal_actions::ProposalCreate2,
    tx_id: &B32,
    signer: Option<[u8; 20]>,
    now: u64,
) -> Result<J, ApiError> {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_tx::proposal_actions as pa;
    let pair = o.action.pair();
    let pk = keys::principal(&o.account);
    let shared = records::exists(s, &pk)? && typed::get::<Principal, _>(s, &pk)?.kind == Principal::SHARED;
    let pol = if shared {
        super::proposals::s_strict(s, &o.account, now)?
            .ok_or_else(|| ApiError::new(422, "unreadable_rules", crate::words::UNREADABLE_RULES))?
    } else {
        None
    };
    let mut fails = match &pol {
        None => Some(Reject::field(codes::NOT_FOUND, 1, 0)),
        Some(x) => {
            let rule = |c: u8| chain_exec::policy::rule(&x.policy, c);
            match pair {
                pa::PAIR_RECOVERY_START if rule(class::RECOVERY).is_none() => {
                    Some(Reject::field(codes::RULE_NOT_MET, 3, 0))
                }
                pa::PAIR_TRANSFER if !chain_exec::policy::is_proposal_rule(rule(class::MONEY).unwrap_or(&[])) => {
                    Some(Reject::field(codes::NOT_PROPOSAL_MODE, 1, 0))
                }
                _ => None,
            }
        }
    };
    if let (Some(x), true) = (&pol, fails.is_none() && pa::is_rule_change(pair)) {
        // 3.
        fails = if o.expires_at <= now {
            Some(Reject::field(codes::EXPIRED_AT_EXECUTION, 2, 0))
        } else if o.expires_at - now > rules.max_proposal_ms {
            Some(Reject::field(codes::LIMIT, 2, 0))
        } else if let Some(w) = signer {
            // 5 and 6: only membership makes a rule change's creator
            // eligible, and a member has at most one of its own open
            // under S's policy.
            if x.policy.member_index(&w).is_none() {
                Some(Reject::new(codes::CREATOR_NOT_ELIGIBLE))
            } else {
                let ph = chain_exec::policy::hash(x).map_err(read_error)?;
                let open = pax::count_of(s, &o.account, &ph, &address_word(&w)).map_err(read_error)?;
                (open >= 1).then(|| Reject::new(codes::TOO_MANY_PROPOSALS))
            }
        } else {
            None
        };
    }
    Ok(json!({
        "kind": "proposal_create2",
        "proposal": h32(&chain_tx::ids::object_id(tx_id, 0, chain_tx::ids::kind::PROPOSAL)),
        "account": h32(&o.account),
        "pair": super::proposals::pair_json(pair),
        "action": super::proposals::action_json_v2(Some(&o.action)),
        "expiresAt": o.expires_at.to_string(),
        "fails": fails.map(refusal_json),
    }))
}

/// PROPOSAL_EXECUTE at opVersion 3's effect (rule version 15, proposed), for
/// a pair the row lists (any other's step 6 refuses, and its effect stays
/// null): the proposal whose action it carries out, with its shared
/// account, pair, action and `closedWhy` as the proposal's read shows them,
/// and what the read says an execution does now (`execute`: "carriesOut",
/// "startsWait", "notYet" or "closed"); and the handler's step 1 refusals
/// it can read: no such proposal (0x1002, field 1), a schemaVersion 1 one
/// (0x2215, field 1), one that takes no executions now (0x2208, field 1),
/// and a pair other than the proposal's (0x2215, field 2 for its opType, 3
/// for its opVersion). For a change of rules, a recovery and a stop, past
/// step 1, the handler's steps 2, 4 and 5 at `now`, the block's time: the
/// policy within the schedule's bounds (0x2D09: at most maxSharedMembers
/// members, and each rule's REP nodes at most maxRepReads reads); S's rule
/// met (0x220D, when `execute` isn't "carriesOut": these rules have no time
/// node, so the head's answer is the block's); and the change run on S as
/// its own handler runs it, in `does` (`rule_change_effect`), its refusal
/// lifted with no detail, as the chain gives it. A payment's rule, whose
/// DELAY can be met at the block and not at the head, and its transfer are
/// the handler's.
fn proposal_execute3_effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    o: &chain_tx::proposal_actions::ProposalExecute3,
    now: u64,
    network_id: &B32,
) -> Result<J, ApiError> {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::StoredProposal;
    use chain_tx::proposal_actions as pa;
    if pa::pair_name(o.pair()).is_none() {
        return Ok(J::Null);
    }
    let mut out = json!({
        "kind": "proposal_execute3",
        "proposal": h32(&o.proposal_id),
        "account": null,
        "pair": null,
        "action": null,
        "execute": null,
        "closedWhy": null,
        "does": null,
        "fails": null,
    });
    let p = match pax::read(s, &o.proposal_id)? {
        None => {
            out["fails"] = refusal_json(Reject::field(codes::NOT_FOUND, 1, 0));
            return Ok(out);
        }
        Some(StoredProposal::V1(_)) => {
            out["fails"] = refusal_json(Reject::field(codes::APPROVAL_FORM, 1, 0));
            return Ok(out);
        }
        Some(StoredProposal::V2(p)) => p,
    };
    let page = super::proposals::proposal(s, rules, network_id, &o.proposal_id, now)?;
    for k in ["account", "pair", "action", "execute", "closedWhy"] {
        out[k] = page[k].clone();
    }
    let mut fail = if !page["closedWhy"].is_null() {
        Some(Reject::field(codes::PROPOSAL_CLOSED, 1, 0))
    } else if o.op_type != p.op_type {
        Some(Reject::field(codes::APPROVAL_FORM, 2, 0))
    } else if o.op_version != p.op_version {
        Some(Reject::field(codes::APPROVAL_FORM, 3, 0))
    } else {
        None
    };
    if fail.is_none() && pa::is_rule_change(p.pair()) {
        let bytes = if matches!(p.pair(), pa::PAIR_POLICY_SET | pa::PAIR_RECOVERY_START) {
            typed::get::<typed::ProposalActionRecord, _>(s, &keys::proposal_action(&o.proposal_id))?.action
        } else {
            p.action.clone()
        };
        let action = pa::Action::decode(p.pair(), &bytes)
            .ok_or_else(|| ApiError::new(500, "state", "the state couldn't be read: a proposal's action"))?;
        // 2.
        if let Some(new) = action.policy() {
            let max_reads = u64::from(rules.max_rep_reads);
            let reads_over = new
                .rules()
                .iter()
                .any(|r| r.nodes.iter().map(shared::rep_need).fold(0u64, u64::saturating_add) > max_reads);
            if new.members.len() > rules.max_shared_members || reads_over {
                fail = Some(Reject::new(codes::ACTION_OUT_OF_BOUNDS));
            }
        }
        // 4.
        if fail.is_none() && page["execute"] != json!("carriesOut") {
            fail = Some(Reject::new(codes::RULE_NOT_MET));
        }
        // 5. S's record reads: the proposal's read answered 422 otherwise.
        let pol = super::proposals::s_strict(s, &p.account, now)?.flatten();
        let run = rule_change_effect(s, rules, &action.op(), &p.account, false, pol.as_ref(), now)?;
        if let Some((does, refused)) = run {
            fail = fail.or(refused.map(|r| Reject::new(r.code)));
            out["does"] = does;
        }
    }
    if let Some(r) = fail {
        out["fails"] = refusal_json(r);
    }
    Ok(out)
}

/// PROPOSAL_CREATE's effect (1.12, rule version 10): the proposal it makes
/// (its id from the txId), the shared account and the payment, and the
/// handler's first two checks: the account is a shared account with a
/// policy (0x1002, field 1) and its MONEY rule is a proposal-mode rule
/// (0x220A, field 1). The rest, the creator's standing and the counts,
/// are the handler's.
fn proposal_create_effect(s: &State, o: &chain_tx::ops::ProposalCreate, tx_id: &B32, now: u64) -> Result<J, ApiError> {
    let pk = keys::principal(&o.account);
    let shared = records::exists(s, &pk)? && typed::get::<Principal, _>(s, &pk)?.kind == Principal::SHARED;
    let pol = if shared { chain_exec::policy::in_force(s, &o.account, now).map_err(read_error)? } else { None };
    let fails = match &pol {
        None => refusal_json(Reject::field(codes::NOT_FOUND, 1, 0)),
        Some(x) => {
            let nodes = chain_exec::policy::rule(&x.policy, class::MONEY).unwrap_or(&[]);
            if chain_exec::policy::is_proposal_rule(nodes) {
                J::Null
            } else {
                refusal_json(Reject::field(codes::NOT_PROPOSAL_MODE, 1, 0))
            }
        }
    };
    Ok(json!({
        "kind": "proposal_create",
        "proposal": h32(&chain_tx::ids::object_id(tx_id, 0, chain_tx::ids::kind::PROPOSAL)),
        "account": h32(&o.account),
        "asset": h32(&o.action.asset_id),
        "amount": o.action.amount.to_string(),
        "recipientKind": o.action.recipient_kind,
        "recipient": h32(&o.action.recipient),
        "expiresAt": o.expires_at.to_string(),
        "fails": fails,
    }))
}

/// PROPOSAL_APPROVE's effect: for each approval in the body, the wallet it
/// recovers to over the proposal's `shared::approve_digest`, whether it is
/// a member of the shared account's policy in force, and whether it holds
/// signing rules of its own (an AccountPolicy record), so a page checks
/// that its own wallet's approval counts before anything is sent; and the
/// handler's refusals it can read: no such proposal (0x1002, field 1), one
/// that takes no approvals now (0x2208, field 1: not open, past
/// `expiresMs`, its action no longer in force, or the account's rules
/// changed, as the proposal read's `closedWhy` says), an approval that
/// recovers no wallet, or under the wallet rules one whose wallet holds a
/// record of its own (0x220C, field 2 and its position). From rule version
/// 17 (proposed, `Rules::wallet_cosign_open`), for a schemaVersion 2
/// record that takes approvals now (no `closedWhy`), each approver also
/// says whether its member's take-back entry stands (`takenBack`, false
/// for a wallet no member), and one whose entry stands is refused as the
/// handler refuses it (0x220C, field 2 and its position). As in the
/// handler, the first refusal stands: a closed proposal's, or an earlier
/// entry's.
fn proposal_approve_effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    o: &chain_tx::ops::ProposalApprove,
    now: u64,
    network_id: &B32,
) -> Result<J, ApiError> {
    use chain_exec::typed::StoredProposal;
    // Either schemaVersion: a schemaVersion 2 record (rule version 15,
    // proposed) takes bearer approvals too.
    let Some(stored) = chain_exec::handlers::proposal_actions::read(s, &o.proposal_id)? else {
        let fails = refusal_json(Reject::field(codes::NOT_FOUND, 1, 0));
        return Ok(
            json!({ "kind": "proposal_approve", "proposal": h32(&o.proposal_id), "approvers": [], "fails": fails }),
        );
    };
    let account = match &stored {
        StoredProposal::V1(p) => p.account,
        StoredProposal::V2(p) => p.account,
    };
    // The digest each approval signs, whether the proposal takes approvals
    // now, and whether a wallet with rules of its own is refused: under the
    // wallet rules for schemaVersion 1, always for schemaVersion 2, as the
    // handler for each; and S's policy in force, a schemaVersion 2
    // proposal's read as its handlers read it (`closed_why_v2`).
    let (schema, digest, closed, fenced, pol) = match &stored {
        StoredProposal::V1(p) => {
            let pol = chain_exec::policy::in_force(s, &p.account, now).map_err(read_error)?;
            let hash_now = match &pol {
                Some(x) => Some(chain_exec::policy::hash(x)?),
                None => None,
            };
            let terms = chain_tx::ops::ProposalCreate {
                account: p.account,
                expires_at: p.expires_ms,
                op_type: p.op_type,
                action: p.action.clone(),
            };
            let digest = shared::approve_digest(network_id, &o.proposal_id, &terms);
            let closed = super::proposals::closed_why(p, rules, now, hash_now);
            (1, Some(digest), closed, rules.shared_signers_by_wallet_rules(), pol)
        }
        StoredProposal::V2(p) => {
            let digest = super::proposals::bearer_digest_v2(network_id, &o.proposal_id, p);
            let (closed, pol, _) = super::proposals::closed_why_v2(s, rules, p, now)?;
            (2, digest, closed, true, pol)
        }
    };
    let mut fails = if closed.is_some() { refusal_json(Reject::field(codes::PROPOSAL_CLOSED, 1, 0)) } else { J::Null };
    // From rule version 17 (proposed, `Rules::wallet_cosign_open`): a
    // member's take-back entry in a schemaVersion 2 record that takes
    // approvals now refuses its bearer approval, as the handler does, and
    // each approver says so. A closed proposal's entries say nothing: its
    // member indices are those of the policy it was made under, which may
    // no longer be in force, and its 0x2208 comes first.
    let takes_back = match &stored {
        StoredProposal::V2(p) if rules.wallet_cosign_open() && closed.is_none() => Some(p),
        _ => None,
    };
    let mut approvers = Vec::new();
    for (i, a) in o.approvals.iter().enumerate() {
        let signer = digest
            .and_then(|d| shared::approval_signers(&d, core::slice::from_ref(a), &Native).ok())
            .and_then(|w| w.first().copied());
        match signer {
            Some(w) => {
                let member = pol.as_ref().is_some_and(|x| x.policy.member_index(&w).is_some());
                let own = records::exists(s, &chain_exec::wallet::key(&w))?;
                let mut one = json!({ "address": h(&w), "member": member, "ownRules": own });
                if fenced && own && fails.is_null() {
                    fails = refusal_json(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1));
                }
                if let Some(p) = takes_back {
                    let index = pol.as_ref().and_then(|x| x.policy.member_index(&w)).filter(|m| *m < 16);
                    let back = index.is_some_and(|m| chain_exec::handlers::proposal_actions::taken_back(p, m as u8));
                    one["takenBack"] = json!(back);
                    if back && fails.is_null() {
                        fails = refusal_json(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1));
                    }
                }
                approvers.push(one);
            }
            None => {
                approvers.push(json!({ "address": null, "member": false }));
                if fails.is_null() {
                    fails = refusal_json(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1));
                }
            }
        }
    }
    Ok(json!({
        "kind": "proposal_approve",
        "proposal": h32(&o.proposal_id),
        "schemaVersion": schema,
        "account": h32(&account),
        "approvers": approvers,
        "closedWhy": closed,
        "fails": fails,
    }))
}

/// PROPOSAL_APPROVE at opVersion 3's effect (rule version 15, proposed):
/// the act; the signing wallet's index in the shared account's policy in
/// force (`member`, null for a wallet no member), whether it has approved
/// and whether that approval counts now (its mark holds), as the proposal
/// read's `members` say; and the handler's refusals it can read before
/// anything is signed: no such proposal (0x1002, field 1), a schemaVersion
/// 1 one (0x2215, field 1), one that takes no approvals now (0x2208, field
/// 1, as `closedWhy` says), terms that differ from the record's (0x220C,
/// the first field that differs, 2 to 6), a rule change's approval by a
/// wallet no member (0x220C, header field 4), and a close by other than a
/// rule change's creator with no other member's approval (0x220C, field
/// 7). Step 9's checks over the keys (a key another member's approval
/// holds, 0x2217) are the proposal read's `members[].keys` and the
/// signature list's. From rule version 17 (proposed,
/// `Rules::wallet_cosign_open`) it also says whether the signing member's
/// take-back entry stands (`takenBack`); its own APPROVE drops the entry,
/// so nothing here is refused for it.
fn proposal_approve3_effect(
    s: &State,
    rules: &chain_tx::rules::Rules,
    o: &chain_tx::proposal_actions::ProposalApprove3,
    signer: Option<[u8; 20]>,
    now: u64,
) -> Result<J, ApiError> {
    use chain_exec::handlers::proposal_actions as pax;
    use chain_exec::typed::StoredProposal;
    use chain_tx::proposal_actions as pa;
    let act = match o.act {
        pa::ACT_APPROVE => "approve",
        pa::ACT_WITHDRAW => "withdraw",
        pa::ACT_CLOSE => "close",
        _ => "other",
    };
    let mut out = json!({
        "kind": "proposal_approve3",
        "proposal": h32(&o.proposal_id),
        "account": h32(&o.account),
        "act": act,
        "member": null,
        "approved": false,
        "counts": false,
        "closedWhy": null,
        "fails": null,
    });
    let p = match pax::read(s, &o.proposal_id)? {
        None => {
            out["fails"] = refusal_json(Reject::field(codes::NOT_FOUND, 1, 0));
            return Ok(out);
        }
        Some(StoredProposal::V1(_)) => {
            out["fails"] = refusal_json(Reject::field(codes::APPROVAL_FORM, 1, 0));
            return Ok(out);
        }
        Some(StoredProposal::V2(p)) => p,
    };
    let (closed, pol, hash_now) = super::proposals::closed_why_v2(s, rules, &p, now)?;
    out["closedWhy"] = json!(closed);
    // The signer's index in the policy the proposal was made under, the one
    // in force while it takes approvals.
    let member = match (&pol, signer) {
        (Some(x), Some(w)) if hash_now == Some(p.policy_hash) => {
            x.policy.member_index(&w).filter(|i| *i < 16).map(|i| (i as u8, w))
        }
        _ => None,
    };
    if let Some((i, w)) = member {
        let approved = p.member_bits >> i & 1 == 1;
        out["member"] = json!(i);
        out["approved"] = json!(approved);
        // Whether the member's take-back entry stands (rule version 17,
        // proposed): its APPROVE clears it, its WITHDRAW writes it.
        if rules.wallet_cosign_open() {
            out["takenBack"] = json!(pax::taken_back(&p, i));
        }
        // As an execution now decides it, a contract wallet's entry by its
        // own check (rule version 19).
        let counts = approved && pax::bit_counts(s, rules, &p, &w, i, now).map_err(super::draft::wallet_read_error)?;
        out["counts"] = json!(counts);
    }
    let i = member.map(|(i, _)| i);
    let fail = if closed.is_some() {
        Some(Reject::field(codes::PROPOSAL_CLOSED, 1, 0))
    } else if let Err(r) = pax::terms(&p, o) {
        Some(r)
    } else {
        match o.act {
            pa::ACT_APPROVE if i.is_none() && pa::is_rule_change(p.pair()) => {
                Some(Reject::header(codes::PROPOSAL_APPROVAL_INVALID, 4))
            }
            pa::ACT_CLOSE => {
                let others = p.member_bits & !i.map_or(0, |i| 1u16 << i);
                let creator = signer.is_some_and(|w| p.creator == address_word(&w));
                (!pa::is_rule_change(p.pair()) || !creator || others != 0)
                    .then(|| Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 7, 0))
            }
            _ => None,
        }
    };
    if let Some(r) = fail {
        out["fails"] = refusal_json(r);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::hash::address_word;
    use chain_tx::shared::PolicyMember;

    fn m(i: u8) -> PolicyNode {
        PolicyNode::new(node::MEMBER, vec![], vec![i])
    }

    fn k_of(k: u8, n: u8) -> Vec<PolicyNode> {
        let mut v: Vec<PolicyNode> = (0..n).map(m).collect();
        v.push(PolicyNode::new(node::AT_LEAST, (0..n).collect(), vec![k]));
        v
    }

    fn policy(n: u8, money: Vec<PolicyNode>, pol: Vec<PolicyNode>) -> Policy {
        let members = (1..=n).map(|i| PolicyMember { kind: 1, id: address_word(&[i; 20]) }).collect();
        Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, pol)])
    }

    #[test]
    fn two_of_three_needs_two_and_refuses_a_third() {
        let sets = Sets::of(&k_of(2, 3), 3);
        assert_eq!((sets.fewest(), sets.most()), (Some(2), Some(2)));
        assert!(sets.alone().is_empty());
        // Nobody yet: each member helps; two more needed.
        assert!((0..3).all(|i| sets.helps(0, i)));
        assert_eq!(sets.fewest_more(0), Some(2));
        // A signed: B and C each help; one more needed.
        assert!(sets.helps(0b001, 1) && sets.helps(0b001, 2));
        assert_eq!(sets.fewest_more(0b001), Some(1));
        assert!(sets.meets(0b011) && sets.complete(0b011));
        // A and B signed: C's signature would make three, more than the
        // rule needs (0x0212), so it doesn't help.
        assert!(!sets.helps(0b011, 2));
        assert!(sets.meets(0b111) && !sets.complete(0b111) && !sets.can_complete(0b111));
        assert_eq!(sets.fewest_more(0b111), None);
    }

    #[test]
    fn one_member_alone_and_a_tree_of_two_ways() {
        // ANY [ALL [A, B], C]: C alone, or A and B.
        let nodes = vec![
            m(0),
            m(1),
            PolicyNode::new(node::ALL, vec![0, 1], vec![]),
            m(2),
            PolicyNode::new(node::ANY, vec![2, 3], vec![]),
        ];
        let sets = Sets::of(&nodes, 3);
        assert_eq!(sets.alone(), vec![2]);
        assert_eq!((sets.fewest(), sets.most()), (Some(1), Some(2)));
        // A signed: B helps, C doesn't (A and C is not minimal).
        assert!(sets.helps(0b001, 1));
        assert!(!sets.helps(0b001, 2));
        assert_eq!(sets.fewest_more(0b001), Some(1));
        assert_eq!(tree(&nodes)["op"], "any");
        assert_eq!(tree(&nodes)["of"][0]["of"][1], json!({ "op": "member", "member": 1 }));
    }

    #[test]
    fn a_policys_json_names_its_rules_and_its_flat_form() {
        let p = policy(3, k_of(2, 3), k_of(3, 3));
        let j = policy_json(&p, None);
        assert_eq!(j["members"][2]["address"], h(&[3; 20]));
        assert!(j["members"][0].get("bound").is_none(), "a shared account's members aren't bound");
        assert_eq!(j["rules"][0]["class"], "money");
        assert_eq!(j["rules"][0]["tree"]["op"], "atLeast");
        assert_eq!(j["rules"][0]["tree"]["k"], 2);
        assert_eq!(j["rules"][1]["fewest"], 3);
        assert_eq!(j["recovery"], false);
        // The flat form reads back as the same policy.
        let body = &j["body"];
        assert_eq!(body["nodes"][3], json!({ "class": 1, "op": node::AT_LEAST, "inputs": [0, 1, 2], "arg": "0x02" }));
        assert_eq!(body["members"][0]["id"], h32(&address_word(&[1; 20])));
    }

    #[test]
    fn a_rule_of_sixteen_members_figures_its_sets() {
        let sets = Sets::of(&k_of(9, 16), 16);
        assert_eq!((sets.fewest(), sets.most()), (Some(9), Some(9)));
        assert_eq!(sets.fewest_more(0b1111), Some(5));
        assert!(sets.helps(0b1111, 15));
    }

    /// A change with bit 7 (rule version 19) still waits after its
    /// appliesAtMs, until its POLICY_DUE item has run: a shared account's
    /// rules read it as not come due and name it by its kind, the rules in
    /// force unchanged; a weaker POLICY_SET replaces a flagged weakening
    /// and is refused beside a flagged recovery (0x220F); a recovery is
    /// refused beside a flagged weakening (0x2211).
    #[test]
    fn a_flagged_change_reads_as_waiting() {
        use chain_exec::typed::PendingPolicy;
        let (id, at, now) = ([0x5c; 32], 1_000, 2_000);
        let (two, one) = (policy(3, k_of(2, 3), k_of(2, 3)), policy(3, k_of(1, 3), k_of(1, 3)));
        let rules = chain_tx::rules::Rules::v1(ZERO32);
        let in_force = chain_exec::policy::InForce { policy: two.clone(), seq: 4 };
        for (kind, word) in [(0x81, "weakening"), (0x82, "recovery")] {
            let mut s = State::new();
            let pr = Principal { kind: Principal::SHARED, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&id), &pr).unwrap();
            let pending = Some(PendingPolicy { kind, policy: one.clone(), applies_at_ms: at });
            chain_exec::policy::put(&mut s, &id, &AccountPolicy { policy: two.clone(), pending, seq: 4 }).unwrap();
            let out = account_rules(&s, &id, now).unwrap();
            assert_eq!(out["cameDue"], false, "{word}");
            assert_eq!((&out["pending"]["kind"], &out["pending"]["waitsForItem"]), (&json!(word), &json!(true)));
            assert_eq!((out["seq"].as_str(), &out["policy"]), (Some("4"), &policy_json(&two, None)), "{word}");
            let effect = |op: &Op| {
                let got = rule_change_effect(&s, &rules, op, &id, false, Some(&in_force), now).unwrap();
                got.expect("a change of rules")
            };
            let (set, set_fails) = effect(&Op::PolicySet(one.clone()));
            let (_, start_fails) = effect(&Op::RecoveryStart(one.clone()));
            let codes_of = (set_fails.map(|r| r.code), start_fails.map(|r| r.code));
            match kind {
                0x81 => {
                    assert_eq!(set["replacesWaiting"], true);
                    assert_eq!(codes_of, (None, Some(codes::WEAKENING_PENDING)));
                }
                _ => assert_eq!(codes_of, (Some(codes::RECOVERY_PENDING), None)),
            }
        }
    }
}
