//! The worst case of every operation and of the envelope, and their
//! measurement: steps 1-8 (`tx::admit_signed_at`), steps 9-10
//! (`tx::execute_signed`), the commit of the writes, and the same on a
//! witness of what the transaction touched. Each case runs under the rule
//! set that runs its operation, and is priced at that rule set's prices:
//! rule version 1 runs BALANCE_TRANSFER alone, and rule set L
//! (`Rules::with_later_ops`) the later rule versions' operations
//! (`World::rule_set_of`).

use std::collections::BTreeSet;

use chain_exec::policy::{self, InForce};
use chain_exec::typed::{
    self, AccountPolicy, ApprovalAt, Capability, GrantBudget, Handle, Hold, Nonce, PayoutRoute, Pending, PendingCount,
    PendingPolicy, Principal, Profile, Proposal, ProposalCount, RatingTotal, SessionKey, Statement, WeightSum,
};
use chain_exec::{tx, work, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Diff, StateView};
use chain_state::{Recorder, State};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::{self, kind};
use chain_tx::merges::{IdentityMerge, IdentityMergeStep};
use chain_tx::ops::{
    budget, code, BalanceTransfer, BudgetLimit, CapabilityGrant, CapabilityRevoke, HandleClaim, IdentityCreate,
    NonceSkip, Op, PayoutRecipient, PayoutSet, PendingClaim, PolicyCancel, ProfileReplace, ProposalApprove,
    ProposalCreate, ProposalExecute, RatingSet, RepRead, Scope, ACCEPT_NONE, CANCEL_WEAKENING, GRANTEE_KEY,
    RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL,
};
use chain_tx::rules::RuleSetKind;
use chain_tx::shared::{self, class, node, Policy, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::statements::{statement_id, ProfileStatementRemove, ProfileStatementSet};
use chain_tx::testing::{SessionKey as EdKey, Wallet};
use serde_json::{json, Value as Json};

use crate::harness::{per_ru, time, us, Stats};
use crate::world::*;

/// One transaction case: its signed bytes and the code it must end with.
pub struct Case {
    pub name: String,
    /// Its index in `kinds()`.
    pub kind: usize,
    /// "op" for an operation's worst case, "envelope" for the envelope's.
    pub group: &'static str,
    pub worst: String,
    pub bytes: Vec<u8>,
    pub expect: u16,
    /// The rule set it runs under (`World::rule_set_of`).
    pub rule_set: RuleSetKind,
}

pub type Later = Box<dyn FnOnce(&mut World) -> Case>;

/// A kind of case: its builder takes an instance number, so a block can
/// hold independent copies of it.
pub struct Kind {
    pub name: &'static str,
    pub build: fn(&mut World, u64) -> Later,
}

pub fn kinds() -> Vec<Kind> {
    let k = |name, build| Kind { name, build };
    vec![
        k("IDENTITY_CREATE", identity_create_16),
        k("IDENTITY_CREATE, cluster of 255", identity_create_255),
        k("PROFILE_REPLACE", profile_replace),
        k("HANDLE_CLAIM", handle_claim),
        k("NONCE_SKIP", nonce_skip),
        k("CAPABILITY_GRANT", capability_grant),
        k("CAPABILITY_REVOKE", capability_revoke),
        k("RATING_SET", rating_set),
        k("BALANCE_TRANSFER", balance_transfer),
        k("BALANCE_TRANSFER, an identity's pending credit", balance_transfer_pending),
        k("PAYOUT_SET", payout_set),
        k("PENDING_CLAIM", pending_claim),
        k("SHARED_CREATE", shared_create),
        k("POLICY_SET", policy_set),
        k("RECOVERY_START", recovery_start),
        k("POLICY_CANCEL", policy_cancel),
        k("PROPOSAL_CREATE", proposal_create),
        k("PROPOSAL_APPROVE", proposal_approve),
        k("PROPOSAL_EXECUTE", proposal_execute_plain),
        k("PROPOSAL_EXECUTE, aliased approvers", proposal_execute_aliased),
        k("IDENTITY_KEEP", identity_keep),
        k("IDENTITY_LEAVE", identity_leave),
        k("PROFILE_STATEMENT_SET", statement_set),
        k("PROFILE_STATEMENT_SET, a first statement", statement_set_first),
        k("PROFILE_STATEMENT_REMOVE", statement_remove),
        k("IDENTITY_MERGE, the start of 15 wallets", merge_start),
        k("IDENTITY_MERGE_STEP, 48 statement slots", merge_step_slots),
        k("envelope: secp256k1 wallet", envelope_wallet),
        k("envelope: Ed25519 session key", envelope_ed25519),
        k("envelope: secp256k1 session key", envelope_secp_key),
        k("envelope: 16 signatures", envelope_16),
        k("envelope: identity with a 4 KB policy", envelope_policy),
    ]
}

/// Instance 0 of every kind, the day's lists, then each case's
/// transaction.
pub fn build(w: &mut World) -> Vec<Case> {
    let all: Vec<(usize, u64)> = (0..kinds().len()).map(|i| (i, 1)).collect();
    let most = w.rules.max_tx_work;
    assert_eq!(most, w.later.max_tx_work, "one maxTxWork in both rule sets");
    build_mix(w, &all, &|_| most)
}

/// `count` instances of each kind given, the day's lists, then the
/// transactions in the order given, each kind's headers carrying
/// `max_work(kind)`.
pub fn build_mix(w: &mut World, mix: &[(usize, u64)], max_work: &dyn Fn(usize) -> u64) -> Vec<Case> {
    let ks = kinds();
    let mut later: Vec<(usize, Later)> = Vec::new();
    for &(i, n) in mix {
        for k in 0..n {
            later.push((i, (ks[i].build)(w, k)));
        }
    }
    w.finalize();
    let out = later
        .into_iter()
        .map(|(i, f)| {
            MAX_WORK.store(max_work(i), std::sync::atomic::Ordering::Relaxed);
            let mut c = f(w);
            c.kind = i;
            c.rule_set = w.rule_set_of(&c.bytes);
            c
        })
        .collect();
    MAX_WORK.store(w.rules.max_tx_work, std::sync::atomic::Ordering::Relaxed);
    out
}

fn op_case(name: &str, worst: String, bytes: Vec<u8>) -> Case {
    Case { name: name.into(), kind: 0, group: "op", worst, bytes, expect: 0, rule_set: RuleSetKind::V1 }
}

fn env_case(name: &str, worst: &str, bytes: Vec<u8>) -> Case {
    Case {
        name: name.into(),
        kind: 0,
        group: "envelope",
        worst: worst.into(),
        bytes,
        expect: 0,
        rule_set: RuleSetKind::V1,
    }
}

/// A tag of instance `k`.
fn tg(tag: &str, k: u64) -> String {
    format!("{tag} #{k}")
}

/// An identity of `n` real wallets, each its own cluster in the day's list.
fn ident(w: &mut World, tag: &str, n: u64) -> (B32, Vec<Wallet>) {
    let ws = wallets(tag, n);
    let p = h32(&format!("identity {tag}"), 0);
    w.identity(&p, &addrs(&ws), true);
    (p, ws)
}

/// A shared account with this policy, its members proven.
fn shared_account(w: &mut World, sid: &B32, pol: &Policy) {
    let pr = Principal { kind: 2, status: 1, created_height: 1, ..Principal::default() };
    w.principal(sid, pr);
    policy::put(&mut w.s, sid, &AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }).unwrap();
    for a in policy::members(pol) {
        w.proven(&a);
    }
    w.balance(HolderKind::Principal, sid, 1_000_000 * ONE);
}

/// Enrolls an Ed25519 session key under grant `g`.
fn enroll(w: &mut World, p: &B32, key: &EdKey, g: &B32, ops: Vec<u16>, scopes: Vec<Scope>, budgets: Vec<GrantBudget>) {
    let sk = SessionKey {
        key_type: 2,
        public_key: key.public_key().to_vec(),
        grant_id: *g,
        status: SessionKey::ACTIVE,
        added_height: 1,
        ..SessionKey::default()
    };
    typed::put(&mut w.s, &keys::session_key(p, &key.key_id()), &sk).unwrap();
    grant_record(w, p, &key.key_id(), g, ops, scopes, budgets);
}

fn grant_record(
    w: &mut World,
    p: &B32,
    grantee: &B32,
    g: &B32,
    ops: Vec<u16>,
    scopes: Vec<Scope>,
    budgets: Vec<GrantBudget>,
) {
    let c = Capability {
        version: 1,
        grantor: *p,
        grantee_kind: GRANTEE_KEY,
        grantee: *grantee,
        ops,
        scopes,
        budgets,
        not_before: 1,
        expires_at: NOW + 30 * chain_exec::params::DAY_MS,
        accept_mode: ACCEPT_NONE,
        status: Capability::ACTIVE,
        created_height: 1,
        ..Capability::default()
    };
    typed::put(&mut w.s, &keys::capability(g), &c).unwrap();
    let pk = keys::principal(p);
    let mut pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
    pr.session_keys += 1;
    pr.grants += 1;
    typed::put(&mut w.s, &pk, &pr).unwrap();
}

fn budgets() -> Vec<GrantBudget> {
    let fee = ids::asset_fake6529();
    vec![
        GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 1 << 60, spent: 0 },
        GrantBudget { kind: budget::NIC, asset_id: ZERO32, limit: 1 << 60, spent: 0 },
        GrantBudget { kind: budget::FEE, asset_id: fee, limit: 1_000 * ONE, spent: 0 },
    ]
}

fn scopes(first: &B32, n: u64) -> Vec<Scope> {
    let mut v: Vec<Scope> =
        (1..n).map(|i| Scope { object_kind: kind::PRINCIPAL, object_id: h32("scope", i) }).collect();
    v.push(Scope { object_kind: kind::PRINCIPAL, object_id: *first });
    v.sort();
    v
}

// ------------------------------------------------------------ operations

fn identity_create_16(w: &mut World, k: u64) -> Later {
    identity_create(w, 16, k)
}

fn identity_create_255(w: &mut World, k: u64) -> Later {
    identity_create(w, 255, k)
}

fn identity_create(w: &mut World, n: u64, k: u64) -> Later {
    let tag = tg(&format!("create {n}"), k);
    let signer = wallet(&tag, 0);
    let mut cluster = vec![signer.address()];
    cluster.extend((1..n).map(|i| addr(&tag, i)));
    let cid_ = h32(&tag, 0);
    for a in &cluster {
        w.leaf(*a, cid_, 50_000, 50_000 / n, n as u8);
        w.balance(HolderKind::Address, &address_word(a), ONE);
    }
    let hnd = handle(&tag, 0);
    Box::new(move |_| {
        let op = Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: hnd, profile_doc_cid: cid(7) });
        let h = header(ZERO32, 1, signer.key_id(), ZERO32);
        let bytes = signed(h, &op, Role0::Wallet(&signer), &[]);
        if n <= 16 {
            op_case(
                "IDENTITY_CREATE",
                format!(
                    "signer's cluster of {n} wallets (maxWalletsPerIdentity), none bound, each with an address \
                     balance to move; a new 15-byte handle; a profile CID; first Nonce and Receivable"
                ),
                bytes,
            )
        } else {
            op_case(
                "IDENTITY_CREATE, cluster of 255",
                format!(
                    "a cluster of {n} wallets, walletCount's u8 maximum: check 2 reads every binding, 16 bind \
                     (tdh-v1.4 gives 1 to 4)"
                ),
                bytes,
            )
        }
    })
}

fn profile_replace(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("profile", k), 1);
    Box::new(move |_| {
        let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: cid(9) });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case("PROFILE_REPLACE", "a first profile of the largest CID; first Nonce".into(), bytes)
    })
}

// --------------------------------------------- profile statements (D192)

/// An identity with an Ed25519 session key whose grant lists both statement
/// operations, and, when `stored` is given, its statement in slot 64, which
/// its wallet set (setBy 1). Rule set L here has the statements opened
/// (`World::new`).
fn statement_identity(w: &mut World, tag: &str, stored: Option<u16>) -> (B32, EdKey, B32) {
    let (p, _) = ident(w, tag, 1);
    let key = ed_key(tag, 0);
    let g = h32(&format!("{tag} grant"), 0);
    let ops = vec![code::PROFILE_STATEMENT_SET, code::PROFILE_STATEMENT_REMOVE];
    enroll(w, &p, &key, &g, ops, vec![], budgets());
    if let Some(t) = stored {
        let st = Statement {
            statement_type: t,
            version: 3,
            content_hash: h32(&format!("{tag} document"), 0),
            set_by: Statement::BY_WALLET,
        };
        typed::put(&mut w.s, &keys::statement(&p, &statement_id(&p, 64)), &st).unwrap();
    }
    (p, key, g)
}

fn statement_set(w: &mut World, k: u64) -> Later {
    let (p, key, g) = statement_identity(w, &tg("statement set", k), Some(0x7FFF));
    Box::new(move |_| {
        let op = Op::ProfileStatementSet(ProfileStatementSet {
            slot: 64,
            expected_version: 3,
            statement_type: 0x7FFF,
            content_hash: h32("statement document", k),
        });
        let bytes = signed(header(p, 2, key.key_id(), g), &op, Role0::Ed(&key), &[]);
        op_case(
            "PROFILE_STATEMENT_SET",
            "an Ed25519 session key revises slot 64's statement: its key, grant and the Statement read, the \
             record rewritten, setBy from 1 to 2; first Nonce"
                .into(),
            bytes,
        )
    })
}

fn statement_set_first(w: &mut World, k: u64) -> Later {
    let (p, key, g) = statement_identity(w, &tg("statement first", k), None);
    Box::new(move |_| {
        let op = Op::ProfileStatementSet(ProfileStatementSet {
            slot: 64,
            expected_version: 0,
            statement_type: 0x0001,
            content_hash: h32("statement first document", k),
        });
        let bytes = signed(header(p, 2, key.key_id(), g), &op, Role0::Ed(&key), &[]);
        op_case(
            "PROFILE_STATEMENT_SET, a first statement",
            "an Ed25519 session key's first statement in slot 64: the Statement read absent, a new record of \
             173 bytes (key 66, value 43 with setBy, leaf 64); first Nonce"
                .into(),
            bytes,
        )
    })
}

fn statement_remove(w: &mut World, k: u64) -> Later {
    let (p, key, g) = statement_identity(w, &tg("statement remove", k), Some(0x0001));
    Box::new(move |_| {
        let op = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 64, expected_version: 3 });
        let bytes = signed(header(p, 2, key.key_id(), g), &op, Role0::Ed(&key), &[]);
        op_case(
            "PROFILE_STATEMENT_REMOVE",
            "an Ed25519 session key removes slot 64's statement: the Statement read and deleted; first Nonce".into(),
            bytes,
        )
    })
}

// --------------------------------------------- identity merges (P61, rule version 10)

/// IDENTITY_MERGE's signed bytes: entry 0, then p's `others` as role 2 and
/// q's `sources` as role 5, each ascending by address.
fn merge_signed(h: TxHeader, op: &Op, entry0: &Wallet, others: &[&Wallet], sources: &[&Wallet]) -> Vec<u8> {
    let mut tx = chain_tx::envelope::SignedTx {
        network_id: NET,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    fn sorted<'a>(ws: &[&'a Wallet]) -> Vec<&'a Wallet> {
        let mut v: Vec<&Wallet> = ws.to_vec();
        v.sort_by_key(|x| x.address());
        v
    }
    tx.signatures = vec![entry0.entry(&id)];
    tx.signatures.extend(sorted(others).iter().map(|x| x.cosigner_entry(&id)));
    tx.signatures.extend(
        sorted(sources)
            .iter()
            .map(|x| chain_tx::header::SigEntry { role: chain_tx::header::ROLE_MERGE_SOURCE, ..x.entry(&id) }),
    );
    tx.encode().unwrap()
}

/// p of one wallet and q of fifteen, every wallet signing (16 entries):
/// the most wallets check 5 reads and effect 3 moves, and no unit.
fn merge_start(w: &mut World, k: u64) -> Later {
    let (p, ps) = ident(w, &tg("merge p", k), 1);
    let (q, qs) = ident(w, &tg("merge q", k), 15);
    w.balance(HolderKind::Address, &address_word(&ps[0].address()), 1_000_000 * ONE);
    // Rule set L's bindings write no membership log; the merge's start logs
    // each wallet's UNBIND and BIND, so the log counts the 16 bound here.
    let lk = keys::membership_log();
    let log = typed::get::<typed::MembershipLog, _>(&w.s, &lk).unwrap();
    let more = typed::MembershipLog { changes: log.changes + 16, wallets: log.wallets + 16, ..log };
    typed::put(&mut w.s, &lk, &more).unwrap();
    Box::new(move |_| {
        let op = Op::IdentityMerge(IdentityMerge { from: q, keep_handle: 0, max_units: 0 });
        let sources: Vec<&Wallet> = qs.iter().collect();
        let bytes = merge_signed(wallet_header(p, &ps[0]), &op, &ps[0], &[], &sources);
        op_case(
            "IDENTITY_MERGE, the start of 15 wallets",
            "p of one wallet merges q of fifteen, all sixteen signing: both sides' caps, the reserve put down, 15              wallets unbound and bound with the log, q MERGING, MergeWork written; no unit"
                .into(),
            bytes,
        )
    })
}

/// A merge into p at stage 7 with q's 64 statement slots filled: a
/// stranger's IDENTITY_MERGE_STEP, principal zero, runs 48 slot units, each
/// a Statement read and deleted, and the return to the reserve's payer.
fn merge_step_slots(w: &mut World, k: u64) -> Later {
    let (p, ps) = ident(w, &tg("merge step p", k), 1);
    let q = h32(&tg("merge step q", k), 0);
    w.principal(
        &q,
        Principal { kind: 1, status: Principal::MERGING, merged_into: p, created_height: 1, ..Principal::default() },
    );
    for slot in 1..=64u8 {
        let st = Statement {
            statement_type: 1,
            version: 1,
            content_hash: h32(&tg("merge step doc", k), u64::from(slot)),
            set_by: Statement::BY_WALLET,
        };
        typed::put(&mut w.s, &keys::statement(&q, &statement_id(&q, slot)), &st).unwrap();
    }
    let merge_id = h32(&tg("merge step id", k), 0);
    let mw = typed::MergeWorkKeyed {
        from: q,
        into: p,
        day: DAY,
        stage: 7,
        matter: 0,
        next: 1,
        due_place: 0,
        merge_id,
        unit_fee: 1_000,
        units_paid: 100,
        reserve_payer: ps[0].address(),
        reserve_asset: ids::asset_fake6529(),
    };
    typed::put(&mut w.s, &keys::merge_work_of(&p), &mw).unwrap();
    w.balance(HolderKind::Escrow, &merge_id, 100_000);
    let sender = Wallet::from_seed(tg("merge step sender", k).as_bytes());
    w.balance(HolderKind::Address, &address_word(&sender.address()), 1_000_000 * ONE);
    Box::new(move |_| {
        let op = Op::IdentityMergeStep(IdentityMergeStep { into: p, max_units: 48 });
        let bytes = signed(wallet_header(ZERO32, &sender), &op, Role0::Wallet(&sender), &[]);
        op_case(
            "IDENTITY_MERGE_STEP, 48 statement slots",
            "a stranger with principal zero runs 48 of q's statement slots, each read and deleted, and returns 48              unitFee to the reserve's payer"
                .into(),
            bytes,
        )
    })
}

fn handle_claim(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("handle", k), 1);
    let old = handle(&tg("old handle", k), 0);
    let pk = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
    typed::put(&mut w.s, &pk, &Principal { handle: old.clone(), ..pr }).unwrap();
    let hd = Handle { principal_id: p, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut w.s, &keys::handle(&old), &hd).unwrap();
    let new = handle(&tg("new handle", k), 0);
    Box::new(move |_| {
        let op = Op::HandleClaim(HandleClaim { handle: new, expected_current: old });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "HANDLE_CLAIM",
            "a new 15-byte handle; the old one RESERVED with its HANDLE_COOLDOWN_END queued".into(),
            bytes,
        )
    })
}

fn nonce_skip(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("skip", k), 1);
    Box::new(move |_| {
        let op = Op::NonceSkip(NonceSkip { key_id: ws[0].key_id(), lane: 7, new_next: 1 << 19 });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case("NONCE_SKIP", "a skip that writes a new Nonce record in another lane".into(), bytes)
    })
}

fn capability_grant(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("grant", k), 1);
    let key = ed_key(&tg("grant", k), 0);
    Box::new(move |_| {
        let fee = ids::asset_fake6529();
        let op = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: key.key_id(),
            grantee_key_type: 2,
            grantee_public_key: key.public_key().to_vec(),
            ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
            flags: 0,
            // Rule version 1 grants no scopes (CHAIN-SPEC 1.3): 0x010D on
            // field 7 at step 6.
            scopes: vec![],
            budgets: vec![
                BudgetLimit { kind: budget::REP, asset_id: ZERO32, limit: 1 << 60 },
                BudgetLimit { kind: budget::NIC, asset_id: ZERO32, limit: 1 << 60 },
                BudgetLimit { kind: budget::FEE, asset_id: fee, limit: 1_000 * ONE },
            ],
            not_before: 0,
            expires_at: NOW + 300 * chain_exec::params::DAY_MS,
            accept_mode: ACCEPT_NONE,
        });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "CAPABILITY_GRANT",
            "an Ed25519 key with both grantable ops and 3 budgets, no scopes in rule version 1; its GRANT_END queued"
                .into(),
            bytes,
        )
    })
}

fn capability_revoke(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("revoke", k), 1);
    let key = ed_key(&tg("revoke", k), 0);
    let g = h32(&tg("revoke grant", k), 0);
    enroll(w, &p, &key, &g, vec![code::PROFILE_REPLACE, code::RATING_SET], scopes(&p, 8), budgets());
    Box::new(move |_| {
        let op = Op::CapabilityRevoke(CapabilityRevoke { grant_id: g, expected_version: 1, p2p_seq_cutoff: 0 });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "CAPABILITY_REVOKE",
            "an ACTIVE grant of 8 scopes and 3 budgets with its ACTIVE key; NAMESPACE_CLEANUP queued".into(),
            bytes,
        )
    })
}

fn rating_set(w: &mut World, k: u64) -> Later {
    // The rater: 16 bound wallets, each in a cluster of two whose other
    // wallet is unbound, so the cap takes the split share of 16 clusters.
    let tag = tg("rater", k);
    let ws: Vec<[u8; 20]> = (0..16).map(|i| addr(&tag, i)).collect();
    let p = h32(&tag, 0);
    w.identity(&p, &ws, false);
    for (i, a) in ws.iter().enumerate() {
        let other = addr(&tg("rater cluster other", k), i as u64);
        let c = h32(&tg("rater cluster", k), i as u64);
        w.leaf(*a, c, 10_000, 5_000, 2);
        w.leaf(other, c, 10_000, 5_000, 2);
    }
    let t = h32(&tg("rating target", k), 0);
    w.identity(&t, &[addr(&tg("rating target wallet", k), 0)], false);
    let key = ed_key(&tag, 0);
    let g = h32(&tg("rater grant", k), 0);
    let fee = ids::asset_fake6529();
    let bs = vec![
        GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 1 << 60, spent: 0 },
        GrantBudget { kind: budget::FEE, asset_id: fee, limit: 1_000 * ONE, spent: 0 },
    ];
    enroll(w, &p, &key, &g, vec![code::RATING_SET], scopes(&t, 8), bs);
    Box::new(move |_| {
        let mut name: String = (0..100).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        name.replace_range(0..8, &format!("{k:08}"));
        let op = Op::RatingSet(RatingSet {
            matter: 1,
            target_kind: 1,
            target: t,
            category: ids::category_id(&name),
            category_name: name,
            value: 1_000,
            prior_version: 0,
        });
        let bytes = signed(header(p, 2, key.key_id(), g), &op, Role0::Ed(&key), &[]);
        op_case(
            "RATING_SET",
            "a rater of 16 wallets in 16 split clusters (the cap's 16 reads); a new rating in a new 100-byte \
             category; an Ed25519 key whose grant has 8 scopes and spends its REP budget"
                .into(),
            bytes,
        )
    })
}

fn balance_transfer(w: &mut World, k: u64) -> Later {
    // Rule version 1's transfer (1.3): principal zero, an address account
    // paying another at once. The worst, an address that never held a
    // balance, which its first credit numbers.
    let from = wallet(&tg("v1 transfer", k), 0);
    w.balance(HolderKind::Address, &address_word(&from.address()), 1_000 * ONE);
    let to = addr(&tg("v1 transfer to", k), 0);
    Box::new(move |_| {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount: 2 * ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&to),
            // Rule version 1's transfer carries no memo.
            memo: ZERO32,
        });
        let bytes = signed(wallet_header(ZERO32, &from), &op, Role0::Wallet(&from), &[]);
        op_case(
            "BALANCE_TRANSFER",
            "rule version 1's: an address account pays an address that never held a balance, which its first \
             credit numbers"
                .into(),
            bytes,
        )
    })
}

fn balance_transfer_pending(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("transfer", k), 1);
    let to = addr(&tg("transfer to", k), 0);
    Box::new(move |_| {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount: 2 * ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&to),
            memo: h32("memo", k),
        });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "BALANCE_TRANSFER, an identity's pending credit",
            "the later rule versions': a credit that pends at an address that never signed: Pending, its \
             balance, both counts, PENDING_EXPIRE queued"
                .into(),
            bytes,
        )
    })
}

fn full_route(tag: &str) -> Vec<PayoutRecipient> {
    let mut v: Vec<PayoutRecipient> =
        (0..32).map(|i| PayoutRecipient { kind: RECIPIENT_PRINCIPAL, id: h32(tag, i), bps: 312 }).collect();
    v.sort_by_key(|r| (r.kind, r.id));
    v[31].bps = 10_000 - 312 * 31;
    v
}

fn payout_set(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("payout", k), 1);
    let mut rs: Vec<B32> = (0..32).map(|i| h32(&tg("payout recipient", k), i)).collect();
    rs.sort();
    for (i, r) in rs.iter().enumerate() {
        w.principal(r, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
        let route = PayoutRoute {
            current: full_route(&tg(&format!("route {i} current"), k)),
            next: full_route(&tg(&format!("route {i} next"), k)),
            next_from_day: DAY + 1,
        };
        typed::put(&mut w.s, &keys::payout_route(r, &ZERO32), &route).unwrap();
    }
    let own = PayoutRoute {
        current: full_route(&tg("own current", k)),
        next: full_route(&tg("own next", k)),
        next_from_day: DAY - 1,
    };
    typed::put(&mut w.s, &keys::payout_route(&p, &ZERO32), &own).unwrap();
    // The steady state: the settle of the day before has finished, so the
    // late-settle gate (1.11, 0x020A) admits the due route.
    let cursor = chain_exec::typed::SettleCursorRecord { finished_day: DAY - 1, ..Default::default() };
    typed::put(&mut w.s, &keys::settle_cursor(), &cursor).unwrap();
    Box::new(move |_| {
        let mut list: Vec<PayoutRecipient> =
            rs.iter().map(|r| PayoutRecipient { kind: RECIPIENT_PRINCIPAL, id: *r, bps: 312 }).collect();
        list[31].bps = 10_000 - 312 * 31;
        let op = Op::PayoutSet(PayoutSet { validator_key_id: ZERO32, recipients: list });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "PAYOUT_SET",
            "32 ACCOUNT recipients (maxPayoutRecipients), each with a full default route to read; its own full \
             route rewritten"
                .into(),
            bytes,
        )
    })
}

fn pending_claim(w: &mut World, k: u64) -> Later {
    let claimer = wallet(&tg("claimer", k), 0);
    let a = claimer.address();
    let mut ids_: Vec<B32> = Vec::new();
    for j in 0..16 {
        let sender = h32(&tg("pending sender", k), j);
        let id = ids::pending_id(&sender, 0);
        let pen = Pending { recipient: a, sender, expires_ms: NOW + 10 * chain_exec::params::DAY_MS };
        typed::put(&mut w.s, &keys::pending(&id), &pen).unwrap();
        w.balance(HolderKind::Pending, &id, 2 * ONE);
        let sc = PendingCount { open: 1, next_seq: 1 };
        typed::put(&mut w.s, &keys::pending_count(PendingCount::SENDER, &sender), &sc).unwrap();
        ids_.push(id);
    }
    let rc = PendingCount { open: 16, next_seq: 0 };
    typed::put(&mut w.s, &keys::pending_count(PendingCount::RECIPIENT, &address_word(&a)), &rc).unwrap();
    ids_.sort();
    Box::new(move |_| {
        let op = Op::PendingClaim(PendingClaim { pending_ids: ids_ });
        let h = header(ZERO32, 1, claimer.key_id(), ZERO32);
        let bytes = signed(h, &op, Role0::Wallet(&claimer), &[]);
        op_case(
            "PENDING_CLAIM",
            "16 items from 16 senders by an address that never signed: its first Receivable, Balance and \
             ADDRESS number"
                .into(),
            bytes,
        )
    })
}

/// The 16 wallets that are members of the shared accounts.
fn members() -> Vec<Wallet> {
    wallets("member", 16)
}

fn shared_create(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("creator", k), 1);
    let ms = members();
    for a in addrs(&ms) {
        w.proven(&a);
    }
    let rules = w.later.clone();
    Box::new(move |_| {
        let pol = heavy_policy(&addrs(&ms), &rules);
        let size = pol.encode().unwrap().len();
        let op = Op::SharedCreate(pol);
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "SHARED_CREATE",
            format!(
                "16 proven members; the largest plain policy, {size} CE bytes, three rules of AT_LEAST over all 16"
            ),
            bytes,
        )
    })
}

/// A transaction of shared account `sid` signed by all 16 members.
fn by_members(sid: B32, nonce: u64, op: &Op, ms: &[Wallet]) -> Vec<u8> {
    let h = TxHeader { nonce, ..header(sid, 1, ms[0].key_id(), ZERO32) };
    let co: Vec<&Wallet> = ms[1..].iter().collect();
    signed(h, op, Role0::Wallet(&ms[0]), &co)
}

fn policy_set(w: &mut World, k: u64) -> Later {
    let ms = members();
    let sid = h32(&tg("shared policy set", k), 0);
    let pol = heavy_policy(&addrs(&ms), &w.later);
    shared_account(w, &sid, &pol);
    Box::new(move |_| {
        let charge = shared::policy_set_work(&pol, true);
        let op = Op::PolicySet(pol);
        op_case(
            "POLICY_SET",
            format!(
                "16 signers; the largest plain policy in force and the same again, so the strengthening check runs \
                 every rule to the end ({charge} RU of subset charge)"
            ),
            by_members(sid, 0, &op, &ms),
        )
    })
}

fn recovery_start(w: &mut World, k: u64) -> Later {
    let ms = members();
    let sid = h32(&tg("shared recovery", k), 0);
    let pol = heavy_policy(&addrs(&ms), &w.later);
    shared_account(w, &sid, &pol);
    let fresh: Vec<[u8; 20]> = (0..16).map(|i| addr(&tg("recovery member", k), i)).collect();
    for a in &fresh {
        w.proven(a);
    }
    let new = heavy_policy(&fresh, &w.later);
    Box::new(move |_| {
        let op = Op::RecoveryStart(new);
        op_case(
            "RECOVERY_START",
            "16 signers; a new policy of 16 new members, each proven, the largest plain policy, written as a \
             pending RECOVERY"
                .into(),
            by_members(sid, 0, &op, &ms),
        )
    })
}

fn policy_cancel(w: &mut World, k: u64) -> Later {
    let ms = members();
    let sid = h32(&tg("shared cancel", k), 0);
    let pol = heavy_policy(&addrs(&ms), &w.later);
    shared_account(w, &sid, &pol);
    let pending = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: pol.clone(), applies_at_ms: NOW + 3_600_000 };
    policy::put(&mut w.s, &sid, &AccountPolicy { policy: pol, pending: Some(pending), seq: 3 }).unwrap();
    Box::new(move |_| {
        let op = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 });
        op_case(
            "POLICY_CANCEL",
            "16 signers; the largest policy in force with the largest pending WEAKENING, a 4 KB record".into(),
            by_members(sid, 0, &op, &ms),
        )
    })
}

fn rep_node(op: u8, cat: &B32, a: u64, b: u64, c: u32) -> PolicyNode {
    let arg = match op {
        node::REP_SUM => [&cat[..], &a.to_be_bytes(), &(0u16).to_be_bytes(), &b.to_be_bytes()].concat(),
        _ => [&cat[..], &a.to_be_bytes(), &(b as u32).to_be_bytes(), &c.to_be_bytes()].concat(),
    };
    PolicyNode::new(op, vec![], arg)
}

fn tdh_sum_node(min: u64) -> PolicyNode {
    PolicyNode::new(node::TDH_SUM, vec![], [&min.to_be_bytes()[..], &0u16.to_be_bytes(), &0u64.to_be_bytes()].concat())
}

/// A proposal-mode policy: these MONEY nodes, POLICY 2 of 3 members.
fn proposal_policy(ms: &[[u8; 20]], money: Vec<PolicyNode>) -> Policy {
    let two = vec![member_node(0), member_node(1), member_node(2), at_least(2, vec![0, 1, 2])];
    Policy::from_rules(members_of(&ms[..3]), vec![(class::MONEY, money), (class::POLICY, two)])
}

fn action(to: &[u8; 20]) -> BalanceTransfer {
    BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: 2 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(to),
        memo: ZERO32,
    }
}

fn proposal_create(w: &mut World, k: u64) -> Later {
    let ms = members();
    let sid = h32(&tg("shared proposal create", k), 0);
    let cats: Vec<B32> = (0..8).map(|i| h32("create category", i)).collect();
    let mut money: Vec<PolicyNode> = cats.iter().map(|c| rep_node(node::REP_SUM, c, 1_000, 10, 0)).collect();
    money.push(PolicyNode::new(node::ANY, (0..8).collect(), vec![]));
    let pol = proposal_policy(&addrs(&ms), money);
    pol.check(&w.later).expect("the create policy");
    shared_account(w, &sid, &pol);
    // The creator: no member, with 8 aliases merged in; only the last REP
    // node finds its weight.
    let (p, ws) = ident(w, &tg("proposal creator", k), 1);
    let pk = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
    let aliases: Vec<B32> = (0..8).map(|i| h32(&tg("creator alias", k), i)).collect();
    typed::put(&mut w.s, &pk, &Principal { merged_from: aliases, ..pr }).unwrap();
    let t = RatingTotal { sum: 500, raters: 3 };
    typed::put(&mut w.s, &keys::rating_total(1, &p, 1, &cats[7]), &t).unwrap();
    let to = addr(&tg("proposal to", k), 0);
    Box::new(move |_| {
        let op = Op::ProposalCreate(ProposalCreate {
            account: sid,
            expires_at: NOW + 14 * chain_exec::params::DAY_MS,
            op_type: code::BALANCE_TRANSFER,
            action: action(&to),
        });
        let bytes = signed(wallet_header(p, &ws[0]), &op, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "PROPOSAL_CREATE",
            "a creator that is no member, with 8 aliases (maxMergedAliases), against 8 REP nodes, eligible by the \
             last: 72 totals read, 192,000 RU of aliases; PROPOSAL_END queued"
                .into(),
            bytes,
        )
    })
}

fn proposal_approve(w: &mut World, k: u64) -> Later {
    let ms = members();
    let sid = h32(&tg("shared proposal approve", k), 0);
    let mut money: Vec<PolicyNode> = (0..8).map(|i| tdh_sum_node(1_000_000_000_000 + i)).collect();
    money.push(PolicyNode::new(node::ANY, (0..8).collect(), vec![]));
    let pol = proposal_policy(&addrs(&ms), money);
    pol.check(&w.later).expect("the approve policy");
    shared_account(w, &sid, &pol);
    let approvers = wallets(&tg("approver", k), 48);
    for (i, a) in approvers.iter().enumerate() {
        let r = h32(&tg("approver principal", k), i as u64);
        w.identity(&r, &[a.address()], true);
    }
    let (sub, sws) = ident(w, &tg("approve submitter", k), 1);
    Box::new(move |w| {
        let id = h32(&tg("proposal approve", k), 0);
        let terms = put_proposal(w, &id, &sid, &pol, 8, 0, k);
        let digest = shared::approve_digest(&NET, &id, &terms);
        let sigs: Vec<Vec<u8>> = approvers.iter().map(|a| a.sign(&digest).to_vec()).collect();
        let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: sigs });
        let bytes = signed(wallet_header(sub, &sws[0]), &op, Role0::Wallet(&sws[0]), &[]);
        op_case(
            "PROPOSAL_APPROVE",
            "48 approvals (the CE maximum), each a wallet bound to its own identity with a leaf, each counted: a \
             recovery, three records, and 8 TDH nodes' sums"
                .into(),
            bytes,
        )
    })
}

/// An OPEN proposal of account `sid` under `pol` in force, snapshot on
/// SNAPSHOT_DAY, with `approvals` approvers already; returns its terms.
fn put_proposal(
    w: &mut World,
    id: &B32,
    sid: &B32,
    pol: &Policy,
    tdh_nodes: usize,
    approvals: u32,
    k: u64,
) -> ProposalCreate {
    let ph = policy::hash(&InForce { policy: pol.clone(), seq: 0 }).unwrap();
    let d = w.held.roots(SNAPSHOT_DAY).expect("the snapshot day's lists");
    let total: u64 = w.leaves.values().map(|l| l.wallet_tdh).sum();
    let terms = ProposalCreate {
        account: *sid,
        expires_at: NOW + 10 * chain_exec::params::DAY_MS,
        op_type: code::BALANCE_TRANSFER,
        action: action(&addr(&tg("proposal to", k), 1)),
    };
    let p = Proposal {
        account: *sid,
        non_member_creator: ZERO32,
        rule_version: 1,
        op_type: code::BALANCE_TRANSFER,
        action: terms.action.clone(),
        policy_hash: ph,
        snapshot_day: SNAPSHOT_DAY,
        wallet_root: d.wallet_root,
        snapshot_total: total,
        created_ms: NOW - 3_600_000,
        expires_ms: terms.expires_at,
        queued_ms: 0,
        status: Proposal::OPEN,
        member_bits: 0,
        sums: vec![WeightSum::default(); tdh_nodes],
        approvals,
    };
    typed::put(&mut w.s, &keys::proposal(id), &p).unwrap();
    // The account's OPEN count, as PROPOSAL_CREATE left it.
    typed::put(&mut w.s, &keys::proposal_count(sid, &ph, &ZERO32), &ProposalCount { open: 1 }).unwrap();
    terms
}

fn proposal_execute_plain(w: &mut World, k: u64) -> Later {
    proposal_execute(w, false, k)
}

fn proposal_execute_aliased(w: &mut World, k: u64) -> Later {
    proposal_execute(w, true, k)
}

fn proposal_execute(w: &mut World, aliased: bool, k: u64) -> Later {
    let ms = members();
    let tag = tg(if aliased { "aliased" } else { "plain" }, k);
    let sid = h32(&format!("shared proposal execute {tag}"), 0);
    // 8 REP nodes x 32 approvers = 256 reads with no aliases; with 8
    // aliases a read costs 27,000 RU, so 2 nodes x 17 approvers fit.
    let (nodes, per_node) = if aliased { (2u64, 17u32) } else { (8, 32) };
    let cats: Vec<B32> = (0..nodes).map(|i| h32(&format!("execute category {tag}"), i)).collect();
    let mut money: Vec<PolicyNode> =
        cats.iter().map(|c| rep_node(node::REP_COUNT, c, 1, u64::from(per_node), 1)).collect();
    money.push(PolicyNode::new(node::ALL, (0..nodes as u8).collect(), vec![]));
    let pol = proposal_policy(&addrs(&ms), money);
    pol.check(&w.later).expect("the execute policy");
    shared_account(w, &sid, &pol);
    let mut approvers = Vec::new();
    for i in 0..per_node {
        let r = h32(&format!("execute approver {tag}"), i.into());
        let pr = Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() };
        w.principal(&r, pr);
        let mut who = vec![r];
        if aliased {
            let al: Vec<B32> = (0..8).map(|j| h32(&format!("execute alias {tag} {i}"), j)).collect();
            let pk = keys::principal(&r);
            let pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
            typed::put(&mut w.s, &pk, &Principal { merged_from: al.clone(), ..pr }).unwrap();
            who.extend(al);
        }
        for c in &cats {
            for x in &who {
                typed::put(&mut w.s, &keys::rating_total(1, x, 1, c), &RatingTotal { sum: 10, raters: 1 }).unwrap();
            }
        }
        approvers.push(r);
    }
    let (sub, sws) = ident(w, &format!("execute submitter {tag}"), 1);
    Box::new(move |w| {
        let id = h32(&format!("proposal execute {tag}"), 0);
        put_proposal(w, &id, &sid, &pol, 0, per_node, k);
        for (i, r) in approvers.iter().enumerate() {
            let at = ApprovalAt { principal_id: *r, cluster: h32(&format!("execute cluster {tag}"), i as u64) };
            typed::put(&mut w.s, &keys::approval_at(&id, i as u32), &at).unwrap();
        }
        let reads: Vec<RepRead> =
            (0..nodes as u8).flat_map(|n| (0..per_node).map(move |a| RepRead { node: n, approver: a })).collect();
        let n_reads = reads.len();
        let op = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: reads });
        let bytes = signed(wallet_header(sub, &sws[0]), &op, Role0::Wallet(&sws[0]), &[]);
        if aliased {
            op_case(
                "PROPOSAL_EXECUTE, aliased approvers",
                format!(
                    "{n_reads} REP reads of approvers with 8 aliases each (27,000 RU a read), the rule met, the \
                     transfer pending"
                ),
                bytes,
            )
        } else {
            op_case(
                "PROPOSAL_EXECUTE",
                format!(
                    "{n_reads} REP reads (maxRepReads) over 8 REP_COUNT nodes, approvers with no alias, the rule \
                     met, the transfer pending"
                ),
                bytes,
            )
        }
    })
}

/// A HELD identity of 16 wallets, all senior, the Hold naming them.
fn held_identity(w: &mut World, tag: &str) -> (B32, Vec<Wallet>) {
    let (p, ws) = ident(w, tag, 16);
    let pk = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
    typed::put(&mut w.s, &pk, &Principal { status: Principal::HELD, ..pr }).unwrap();
    let mut seniors = addrs(&ws);
    seniors.sort();
    let hold = Hold { held_day: DAY - 1, senior_at_hold: 16, keep_ends_ms: 0, contested: 0, seniors };
    typed::put(&mut w.s, &keys::hold(&p), &hold).unwrap();
    (p, ws)
}

fn identity_keep(w: &mut World, k: u64) -> Later {
    let (p, ws) = held_identity(w, &tg("keep", k));
    Box::new(move |_| {
        let bytes = signed(wallet_header(p, &ws[3]), &Op::IdentityKeep, Role0::Wallet(&ws[3]), &[]);
        op_case(
            "IDENTITY_KEEP",
            "the first KEEP of a round of a HELD identity of 16 wallets: Keep, Hold, KEEP_DUE queued".into(),
            bytes,
        )
    })
}

fn identity_leave(w: &mut World, k: u64) -> Later {
    let (p, ws) = held_identity(w, &tg("leave", k));
    // Its policy: 16 members, three rules of one MEMBER node each; LEAVE
    // rewrites it as ALL over the 15 still bound.
    let one = |i: u8| vec![member_node(i)];
    let pol = Policy::from_rules(members_of(&addrs(&ws)), vec![(1, one(0)), (2, one(1)), (3, one(2))]);
    policy::put(&mut w.s, &p, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    Box::new(move |_| {
        let bytes = signed(wallet_header(p, &ws[0]), &Op::IdentityLeave, Role0::Wallet(&ws[0]), &[]);
        op_case(
            "IDENTITY_LEAVE",
            "the anchor of a HELD identity of 16 wallets with a 16-member policy: the unbinding, the policy \
             rewritten as ALL over 15, the anchor moved"
                .into(),
            bytes,
        )
    })
}

// ------------------------------------------------------------ the envelope

/// A warm namespace and a profile of the same size: no new state, so the
/// time is the signature, the reads and the nonce.
fn warm(w: &mut World, p: &B32, key_id: &B32) {
    typed::put(&mut w.s, &keys::nonce(p, key_id, 0), &Nonce { next: 5 }).unwrap();
    let pf = Profile { version: 3, doc_cid: cid(3), updated_height: 1 };
    typed::put(&mut w.s, &keys::profile(p), &pf).unwrap();
}

fn profile_op() -> Op {
    Op::ProfileReplace(ProfileReplace { expected_version: 3, doc_cid: cid(4) })
}

fn envelope_wallet(w: &mut World, k: u64) -> Later {
    let (p, ws) = ident(w, &tg("envelope wallet", k), 1);
    warm(w, &p, &ws[0].key_id());
    Box::new(move |_| {
        let h = TxHeader { nonce: 5, ..wallet_header(p, &ws[0]) };
        env_case(
            "envelope: secp256k1 wallet",
            "PROFILE_REPLACE by a wallet: one secp256k1 recovery, a warm namespace, no new state",
            signed(h, &profile_op(), Role0::Wallet(&ws[0]), &[]),
        )
    })
}

fn envelope_ed25519(w: &mut World, k: u64) -> Later {
    let (p, _) = ident(w, &tg("envelope ed25519", k), 1);
    let key = ed_key(&tg("envelope", k), 0);
    let g = h32(&tg("envelope grant", k), 0);
    enroll(w, &p, &key, &g, vec![code::PROFILE_REPLACE], vec![], budgets());
    warm(w, &p, &key.key_id());
    Box::new(move |_| {
        let h = TxHeader { nonce: 5, ..header(p, 2, key.key_id(), g) };
        env_case(
            "envelope: Ed25519 session key",
            "PROFILE_REPLACE by an Ed25519 session key: its key and grant read, a warm namespace",
            signed(h, &profile_op(), Role0::Ed(&key), &[]),
        )
    })
}

fn envelope_secp_key(w: &mut World, k: u64) -> Later {
    let (p, _) = ident(w, &tg("envelope secp key", k), 1);
    let key = wallet(&tg("envelope secp key", k), 0);
    let g = h32(&tg("envelope secp grant", k), 0);
    let sk =
        SessionKey { key_type: 1, grant_id: g, status: SessionKey::ACTIVE, added_height: 1, ..SessionKey::default() };
    typed::put(&mut w.s, &keys::session_key(&p, &key.key_id()), &sk).unwrap();
    grant_record(w, &p, &key.key_id(), &g, vec![code::PROFILE_REPLACE], vec![], budgets());
    warm(w, &p, &key.key_id());
    w.proven(&key.address());
    Box::new(move |_| {
        let h = TxHeader { nonce: 5, ..header(p, 1, key.key_id(), g) };
        env_case(
            "envelope: secp256k1 session key",
            "PROFILE_REPLACE by a secp256k1 session key: a recovery, its key and grant read",
            signed(h, &profile_op(), Role0::Wallet(&key), &[]),
        )
    })
}

fn envelope_16(w: &mut World, k: u64) -> Later {
    // A shared account whose MONEY rule needs all 16 members.
    let ms = members();
    let sid = h32(&tg("shared envelope", k), 0);
    let pol = heavy_policy(&addrs(&ms), &w.later);
    shared_account(w, &sid, &pol);
    typed::put(&mut w.s, &keys::nonce(&sid, &ZERO32, 0), &Nonce { next: 5 }).unwrap();
    let (r, _) = ident(w, &tg("envelope recipient", k), 1);
    let to = typed::get::<typed::BoundAt, _>(&w.s, &keys::bound_at(&r, 0)).unwrap().address;
    Box::new(move |_| {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&to),
            memo: ZERO32,
        });
        env_case(
            "envelope: 16 signatures",
            "BALANCE_TRANSFER of a shared account whose MONEY rule needs all 16 members: 16 recoveries, the policy \
             read and the minimal-set rule, to a bound address",
            by_members(sid, 5, &op, &ms),
        )
    })
}

// ------------------------------------------------------------ measurement

pub struct Witness {
    pub bytes: usize,
    pub keys: usize,
    /// The keys steps 1-10 read, by whether the state held them.
    pub reads: crate::harness::Reads,
    pub decode: Stats,
    pub admit: Stats,
    pub exec: Stats,
}

pub struct TxResult {
    pub name: String,
    pub kind: usize,
    /// The rule set it ran under, whose prices its RU are.
    pub rule_set: RuleSetKind,
    /// What its reads come to at that rule set's read prices.
    pub read_ru: u64,
    /// Step 9's least maxWork (5.4).
    pub bound: u64,
    pub group: &'static str,
    pub worst: String,
    pub code: u16,
    pub expect: u16,
    pub tx_bytes: usize,
    pub sigs: usize,
    pub ru_used: u64,
    pub op_work: u64,
    pub sig_work: u64,
    pub state_bytes: u64,
    pub writes: usize,
    pub admit: Stats,
    pub exec: Stats,
    pub commit: Stats,
    pub witness: Witness,
}

impl TxResult {
    pub fn total_median(&self) -> u64 {
        self.admit.median() + self.exec.median()
    }

    pub fn total_worst(&self) -> u64 {
        self.admit.worst() + self.exec.worst()
    }

    pub fn witness_total_median(&self) -> u64 {
        self.witness.decode.median() + self.witness.admit.median() + self.witness.exec.median()
    }

    pub fn json(&self) -> Json {
        let ru = self.ru_used;
        json!({
            "name": self.name,
            "ruleSet": rule_set_name(self.rule_set),
            "group": self.group,
            "worstCase": self.worst,
            "code": format!("0x{:04X}", self.code),
            "expectedCode": format!("0x{:04X}", self.expect),
            "txBytes": self.tx_bytes,
            "signatures": self.sigs,
            "ruUsed": ru,
            "opWork": self.op_work,
            "sigWork": self.sig_work,
            "newStateBytes": self.state_bytes,
            "keysWritten": self.writes,
            "presentReads": self.witness.reads.present,
            "absentReads": self.witness.reads.absent,
            "readRu": self.read_ru,
            // opWork less its reads at the rule set's prices: the compute
            // it prices, negative where the price counts fewer reads than
            // the run made.
            "computeRu": self.op_work as i64 - self.read_ru as i64,
            "admit": self.admit.json(),
            "execute": self.exec.json(),
            "commit": self.commit.json(),
            "totalMedianNs": self.total_median(),
            "totalWorstNs": self.total_worst(),
            "nsPerRuMedian": per_ru(self.total_median(), ru),
            "nsPerRuWorst": per_ru(self.total_worst(), ru),
            "ruPerMsMedian": if self.total_median() == 0 { 0.0 } else { ru as f64 * 1e6 / self.total_median() as f64 },
            "nsPerRuWithCommitMedian": per_ru(self.total_median() + self.commit.median(), ru),
            "witness": {
                "bytes": self.witness.bytes,
                "keys": self.witness.keys,
                "decode": self.witness.decode.json(),
                "admit": self.witness.admit.json(),
                "execute": self.witness.exec.json(),
                "totalMedianNs": self.witness_total_median(),
                "nsPerRuMedian": per_ru(self.witness_total_median(), ru),
            },
        })
    }

    pub fn print(&self) {
        let flag = if self.code == self.expect { "" } else { "  CODE MISMATCH" };
        println!(
            "{:<38} {:<2} ru {:>9}  op {:>9} sig {:>6} st {:>5}B | admit {:>8.1} exec {:>8.1} (worst {:>8.1}) us | {:>6.1} ns/RU \
             | commit {:>7.1} us | witness {:>6} B {:>8.1} us | heap {:>7} B  code 0x{:04X}{flag}",
            self.name,
            rule_set_name(self.rule_set),
            self.ru_used,
            self.op_work,
            self.sig_work,
            self.state_bytes,
            us(self.admit.median()),
            us(self.exec.median()),
            us(self.total_worst()),
            per_ru(self.total_median(), self.ru_used),
            us(self.commit.median()),
            self.witness.bytes,
            us(self.witness_total_median()),
            self.exec.peak_bytes.max(self.admit.peak_bytes),
            self.code,
        );
    }
}

/// A rule set's name in the table and the summary: "v1" or "L".
pub fn rule_set_name(k: RuleSetKind) -> &'static str {
    match k {
        RuleSetKind::V1 => "v1",
        RuleSetKind::L => "L",
    }
}

/// A case once, untimed: steps 1-10 under its rule set, and the code it
/// ended with (the smoke test's run).
#[cfg(test)]
pub fn run_once(w: &World, c: &Case) -> u16 {
    run_on(&w.s, w, c).1.code
}

/// Steps 1-10 of a case on `view`: the outcome, with the co-signers.
fn run_on<V: StateView + ?Sized>(
    view: &V,
    w: &World,
    c: &Case,
) -> (chain_tx::envelope::Admitted, chain_exec::Executed) {
    let (a, signers) = match tx::admit_signed_at(view, &c.bytes, w.rules_of(c.rule_set).0, &block(), &Native) {
        Ok(x) => x,
        Err(e) => panic!("{}: refused at steps 1-8: {e:?}", c.name),
    };
    match tx::execute_signed(view, &w.env_of(c.rule_set), &a, &signers.cosigners) {
        Ok(TxOutcome::Executed(e)) => (a, e),
        other => panic!("{}: not executed: {other:?}", c.name),
    }
}

pub fn measure(w: &mut World, c: &Case, reps: usize) -> TxResult {
    let blk = block();
    let (admit, (a, signers)) = time(reps, || {
        tx::admit_signed_at(&w.s, &c.bytes, w.rules_of(c.rule_set).0, &blk, &Native)
            .unwrap_or_else(|e| panic!("{}: refused at steps 1-8: {e:?}", c.name))
    });
    let env = w.env_of(c.rule_set);
    let params = w.rules_of(c.rule_set).1;
    let (exec, out) = time(reps, || tx::execute_signed(&w.s, &env, &a, &signers.cosigners).unwrap());
    let e = match out {
        TxOutcome::Executed(e) => e,
        TxOutcome::Inadmissible(r) => panic!("{}: inadmissible at step 9: {r:?}", c.name),
    };
    if e.code != c.expect {
        eprintln!("cost_bench: {} ended 0x{:04X}, not 0x{:04X} (detail {})", c.name, e.code, c.expect, e.detail);
    }
    let sig_work = work::signatures_work(&a.tx.signatures).unwrap();
    let state_bytes = work::new_state_bytes(&w.s, &e.diff).unwrap();
    let op_work = e.ru_used.saturating_sub(sig_work + u64::from(params.state_ru_per_byte) * state_bytes);
    let has_policy = tx::policy_read_bytes(&w.s, &a.tx.header.principal).unwrap().is_some();
    let bound = work::admission_bound(&a.op, &a.tx.signatures, params, has_policy).unwrap();

    // The commit: the writes applied to full state and the roots, then
    // undone (untimed).
    let undo: Diff = e.diff.keys().map(|k| (k.clone(), w.s.get(k).unwrap())).collect();
    let before = w.s.roots();
    let mut commit = Stats::default();
    for i in 0..=reps {
        let base = crate::alloc::mark();
        let t = std::time::Instant::now();
        w.s.apply(&e.diff).unwrap();
        std::hint::black_box(w.s.roots());
        let ns = t.elapsed().as_nanos() as u64;
        let peak = crate::alloc::peak_since(base);
        w.s.apply(&undo).unwrap();
        if i > 0 {
            commit.ns.push(ns);
            commit.peak_bytes = commit.peak_bytes.max(peak);
        }
    }
    assert_eq!(w.s.roots(), before, "the commit undone");

    let witness = on_witness(w, c, &e, reps);
    TxResult {
        name: c.name.clone(),
        kind: c.kind,
        rule_set: c.rule_set,
        read_ru: witness.reads.ru(w.rules_of(c.rule_set).0),
        bound,
        group: c.group,
        worst: c.worst.clone(),
        code: e.code,
        expect: c.expect,
        tx_bytes: c.bytes.len(),
        sigs: a.tx.signatures.len(),
        ru_used: e.ru_used,
        op_work,
        sig_work,
        state_bytes,
        writes: e.diff.len(),
        admit,
        exec,
        commit,
        witness,
    }
}

/// The case on a witness of the keys it read and wrote, sent through the
/// witness's wire form: the decode, then steps 1-10.
fn on_witness(w: &World, c: &Case, e: &chain_exec::Executed, reps: usize) -> Witness {
    let rec = Recorder::new(&w.s);
    let (_, again) = run_on(&rec, w, c);
    assert_eq!(again.diff, e.diff, "{}: the same writes through a recorder", c.name);
    let read: BTreeSet<Vec<u8>> = rec.keys();
    let reads = crate::harness::Reads::of(&w.s, &read);
    let mut touched = read;
    touched.extend(e.diff.keys().cloned());
    let wire = w.s.witness(&touched).encode_witness();
    let (app, reg) = w.s.roots();
    let (decode, wit) = time(reps, || State::decode_witness(&wire, &app, &reg).unwrap());
    let blk = block();
    let (admit, (a, signers)) = time(reps, || {
        tx::admit_signed_at(&wit, &c.bytes, w.rules_of(c.rule_set).0, &blk, &Native).expect("admitted on the witness")
    });
    let env = w.env_of(c.rule_set);
    let (exec, out) = time(reps, || tx::execute_signed(&wit, &env, &a, &signers.cosigners).unwrap());
    match out {
        TxOutcome::Executed(x) => assert_eq!(x.diff, e.diff, "{}: the witness gives the same writes", c.name),
        other => panic!("{}: on the witness {other:?}", c.name),
    }
    Witness { bytes: wire.len(), keys: touched.len(), reads, decode, admit, exec }
}

fn envelope_policy(w: &mut World, k: u64) -> Later {
    // An identity of 16 wallets whose policy in force and pending change
    // are the largest plain ones: step 8 reads the policy in force for any
    // transaction of an identity, here an ungoverned PROFILE_REPLACE.
    let (p, ws) = ident(w, &tg("envelope policy", k), 16);
    let pol = heavy_policy(&addrs(&ws), &w.later);
    let pending = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: pol.clone(), applies_at_ms: NOW + 3_600_000 };
    policy::put(&mut w.s, &p, &AccountPolicy { policy: pol, pending: Some(pending), seq: 1 }).unwrap();
    warm(w, &p, &ws[0].key_id());
    Box::new(move |_| {
        let h = TxHeader { nonce: 5, ..wallet_header(p, &ws[0]) };
        env_case(
            "envelope: identity with a 4 KB policy",
            "PROFILE_REPLACE by one wallet of an identity whose AccountPolicy holds the largest policy and the \
             largest pending change: the record read and decoded at step 8",
            signed(h, &profile_op(), Role0::Wallet(&ws[0]), &[]),
        )
    })
}
