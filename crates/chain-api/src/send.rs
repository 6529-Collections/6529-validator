//! `POST /api/v1/transfers/draft` and `POST /api/v1/transfers`: a
//! BALANCE_TRANSFER drafted for the holder's wallet to sign, then sent
//! through the node's own pool (API-SAMPLES 6 and 7, CHAIN-SPEC 1.3).
//!
//! **The draft** is the wallet's transfer at principal zero (1.3: its
//! namespace is (zero, its address word, lane 0)), the namespace's next
//! nonce after this node's own drafts and transfers still out, valid
//! until an hour after the pass, from a minute before it or from the head
//! block's slot start, whichever is earlier (never more than the rule
//! set's maxValidityMs before its end), with node-api's maxFee and the
//! transfer's maxWork at the next slot's base fees and no tip.
//! Its EIP-712 typed data comes from chain-tx's schema table, so the
//! wallet signs the same digest the chain hashes, the txId.
//!
//! **The submit** checks the draft is fresh and unused, that the signature
//! recovers to the draft's wallet, and that the wallet still holds the
//! amount and its most fee, so the holder never pays for a transfer that
//! would fail. The pool's admission (1.5) then judges it on the driver
//! thread, writes it to own.log and sends it. A retry of the same signed
//! draft answers as sent again, deduplicated by its txId; another
//! signature over a sent draft is `draft_used`.
//!
//! The drafts live in memory for the node's run. The transfers sent are
//! the pool's own.log's (H15): the book takes each one the pool takes, and
//! after a restart it takes back every own transfer own.log holds
//! ([`Books::restore`]), so the waiting rows, the nonces still out and the
//! balance they claim survive it. A transfer sent is listed as
//! `waiting_for_block` until the index has it on the read's chain,
//! `replaced` once the finalized state used its nonce without it, and
//! `expired` once the chain's time has passed its `expiresAt` without
//! either. A waiting one this node's pool let go for a reason every pool
//! shares (fees past its `maxFee`, a wallet short of its reserve, its hour
//! over) carries why in `error` ([`say_left`]).
//!
//! **Nonces.** The wallet's spendable balance and its next nonce come
//! from one state, the read's head's ([`AccountRead`]). A transfer sent
//! below that nonce has paid there or never will: it claims nothing and
//! holds no nonce. A new draft takes the lowest nonce at or above it that
//! no transfer the pool holds is on: one an expiry left free, or one a
//! transfer the pool let go of is on. In that last case only one of the
//! two can land, and the draft names the earlier one (`replaces`) unless
//! it is a resend of it: the same recipient and amount.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chain_tx::codes::Reject;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_SIGNER};
use chain_tx::ops::{code, BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::schema::devnet_registry as registry;
use chain_tx::schema::{Ty, Value};
use node_api::chain::{
    Amount, ChainApiError, Direction, DraftFee, DraftSponsor, Refusal, Replaces, Submitted, Transfer, TransferDraft,
    TransferDraftRequest, TransferState,
};
use node_api::hex::{h, h32, parse32};
use serde_json::{json, Map};

use chain_exec::fees::sponsor::Sponsor;
use chain_node::read::ports::OwnReply;
use chain_node::read::{AccountRead, ChainRead};
use chain_node::shell::OwnTx;
use chain_node::sm::mempool::Dropped;
use chain_node::sm::txstatus::{may_land, status, TxStatus};

use crate::chain::ChainInfo;
use crate::fees::transfer_fees_with;
use crate::transfers::parse_address;
use crate::words::{transfer_refusal, Transfer as Why};

/// How long a draft and its transfer are valid, from the pass's time. A
/// transfer starts a minute before that time, or at the head block's slot
/// start when that is earlier, but never more than maxValidityMs before
/// its end, as API mode's drafts do (`api_mode::draft::default_not_before`).
pub const VALID_MS: u64 = 3_600_000;

/// The wallet's key type, secp256k1, and fee mode 3: the signer's account
/// pays (P28 7.5).
const SECP256K1: u8 = 1;
const FEE_MODE_SIGNER: u8 = 3;

fn refused(t: Why) -> ChainApiError {
    ChainApiError::Refused(transfer_refusal(t))
}

/// A draft the node gave out.
#[derive(Clone, Debug)]
struct Draft {
    tx: SignedTx,
    tx_id: B32,
    wallet: [u8; 20],
    /// The key type the wallet signs with: 1, or 5 or 6 (rule version 9).
    key_type: u8,
    to: [u8; 20],
    amount: u128,
    most: u128,
    /// Whether an allowance pays its fee whatever the outcome: the wallet's
    /// claim is its amount alone, and a refusal says so.
    fee_sponsored: bool,
    /// Its signature once sent.
    sent_with: Option<Vec<u8>>,
}

/// A transfer this node sent, until the index has it.
#[derive(Clone, Debug)]
struct Sent {
    to: [u8; 20],
    amount: u128,
    max_fee: u128,
    /// The most its fee may take of the wallet's own balance: the draft's
    /// `most`, nothing where an allowance pays the fee whatever the
    /// outcome. One read back from the pool claims its `max_fee`.
    most: u128,
    nonce: u64,
    at_ms: u64,
    expires_ms: u64,
}

/// The node's drafts and the transfers it sent.
#[derive(Debug, Default)]
pub struct Book {
    writing: bool,
    drafts: BTreeMap<String, Draft>,
    sent: BTreeMap<B32, Sent>,
    /// What the pool last said it let go of, and why ([`Books::left`]).
    left: BTreeMap<B32, Dropped>,
}

/// The book, shared by the routes.
#[derive(Debug, Default)]
pub struct Books(Mutex<Book>);

/// One wallet and nonce lane per book. Keep its nonce and balance checks
/// together through admission, without holding the mutex across a driver call.
pub(crate) struct TransferWrite(Arc<Books>);

impl Drop for TransferWrite {
    fn drop(&mut self) {
        self.0.lock().writing = false;
    }
}

impl TransferWrite {
    /// The driver owns the pending write even if the caller stops waiting.
    /// A discarded command drops the guard without recording a transfer.
    pub(crate) fn reply(self, sent: ToSend, at_ms: u64, notify: OwnReply) -> OwnReply {
        Box::new(move |verdict| {
            if matches!(verdict, Some(Ok(_))) {
                record(&self.0, &sent, at_ms);
            }
            drop(self);
            notify(verdict);
        })
    }
}

impl Books {
    fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn begin_write(self: &Arc<Self>) -> Result<TransferWrite, ChainApiError> {
        let mut book = self.lock();
        if book.writing {
            return Err(ChainApiError::Unavailable);
        }
        book.writing = true;
        Ok(TransferWrite(self.clone()))
    }

    /// Of `ids`, those this node's pool let go, and why: its `answer` when
    /// it gave one, kept, else what it last said of each. A pool slow to
    /// answer one read doesn't turn a dropped transfer back to waiting.
    pub fn left(&self, ids: &[B32], answer: Option<BTreeMap<B32, Dropped>>) -> BTreeMap<B32, Dropped> {
        let mut book = self.lock();
        match answer {
            Some(now) => {
                for id in ids {
                    match now.get(id) {
                        Some(why) => book.left.insert(*id, *why),
                        None => book.left.remove(id),
                    };
                }
                now
            }
            None => ids.iter().filter_map(|id| book.left.get(id).map(|why| (*id, *why))).collect(),
        }
    }

    /// The nonce transfer `id`, one this node sent, signed for.
    pub fn nonce_of(&self, id: &B32) -> Option<u64> {
        self.lock().sent.get(id).map(|s| s.nonce)
    }

    /// The transfers sent that `read`'s chain doesn't hold, newest first.
    pub fn out(&self, on_chain: impl Fn(&B32) -> bool) -> Vec<B32> {
        let book = self.lock();
        let mut v: Vec<(&B32, &Sent)> = book.sent.iter().filter(|(id, _)| !on_chain(id)).collect();
        v.sort_by_key(|(_, s)| core::cmp::Reverse(s.at_ms));
        v.into_iter().map(|(id, _)| *id).collect()
    }

    /// Every transfer sent, by txId.
    pub fn sent_ids(&self) -> Vec<B32> {
        self.lock().sent.keys().copied().collect()
    }

    /// Takes back the transfers own.log holds that `wallet` sent, after a
    /// restart: each own transaction that is the wallet's BALANCE_TRANSFER,
    /// once by txId. Returns how many it added.
    pub fn restore(&self, own: &[OwnTx], wallet: &[u8; 20]) -> usize {
        let word = address_word(wallet);
        let mut book = self.lock();
        let mut added = 0;
        for o in own {
            if book.sent.contains_key(&o.tx_id) {
                continue;
            }
            let Ok(tx) = SignedTx::decode(&o.bytes) else { continue };
            if tx.op_type != code::BALANCE_TRANSFER || tx.header.key_id != word {
                continue;
            }
            let Some(Op::BalanceTransfer(t)) = Op::from_value(tx.op_type, &tx.body) else { continue };
            if t.recipient[..12].iter().any(|b| *b != 0) {
                continue;
            }
            let mut to = [0u8; 20];
            to.copy_from_slice(&t.recipient[12..]);
            book.sent.insert(
                o.tx_id,
                Sent {
                    to,
                    amount: t.amount,
                    max_fee: tx.header.max_fee,
                    most: tx.header.max_fee,
                    nonce: tx.header.nonce,
                    at_ms: o.sent_ms,
                    expires_ms: tx.header.expires_at,
                },
            );
            added += 1;
        }
        added
    }

    /// The transfers sent and not on `read`'s chain, newest first, where
    /// the chain and its time put them (`sm::txstatus`): replaced once the
    /// finalized state used its nonce (the C2 review's L-b), else waiting
    /// for a block until the finalized block's slot starts at or past
    /// their expiry, then expired. This node's pool dropping one doesn't
    /// end it: peers may still propose it. Both ends hold once reached,
    /// except that an expired transfer whose nonce a later one used then
    /// reads replaced, which says why. The book holds BALANCE_TRANSFERs
    /// alone: a batch payment this node submitted has no waiting rows here,
    /// and its payments' rows show once a block holds it.
    pub fn waiting(&self, read: &ChainRead, on_chain: impl Fn(&B32) -> bool) -> Vec<Transfer> {
        // With the index poisoned, a transfer that landed after the failed
        // write has no row, so it can't be told from one another transfer
        // overtook: none reads replaced, all wait (the C2 review's L-a2).
        let poisoned = crate::awards::lock(read).is_poisoned();
        let used = if poisoned { 0 } else { crate::awards::own_account(read).map_or(0, |a| a.final_next_nonce) };
        let ids = self.out(&on_chain);
        let book = self.lock();
        ids.iter()
            .filter_map(|id| {
                let s = book.sent.get(id)?;
                let state = if s.nonce < used {
                    TransferState::Replaced
                } else {
                    match status(None, s.expires_ms, read.finalized.time_ms) {
                        TxStatus::Expired => TransferState::Expired,
                        _ => TransferState::WaitingForBlock,
                    }
                };
                let error = None;
                Some(Transfer {
                    result_recorded: true,
                    held: None,
                    held_unknown: false,
                    batch_of: None,
                    fee_paid_by: None,
                    id: h32(id),
                    dir: Direction::Out,
                    counterparty: h(&s.to),
                    amount: Amount(s.amount),
                    fee: None,
                    max_fee: Amount(s.max_fee),
                    state,
                    height: None,
                    time: s.at_ms,
                    final_time: None,
                    final_eta: None,
                    safe: false,
                    error,
                })
            })
            .collect()
    }

    /// What the transfers sent that may still land claim of the wallet,
    /// and the nonces they are on, against `acc`, the read's head's own
    /// account. One below the head's next nonce has paid in its spendable
    /// balance or never will, since the chain used the nonce (the C2
    /// review's H1, and M-a for a dropped transfer a resend overtook), and
    /// one the chain's time has passed the expiry of can't land: neither
    /// claims anything or holds its nonce. A draft not sent claims
    /// nothing. Transfers on one nonce can't both land, so a nonce claims
    /// the most of its transfers'.
    fn outstanding(&self, read: &ChainRead, acc: &AccountRead, seen: &Seen<'_>) -> Outstanding {
        let book = self.lock();
        let mut out = Outstanding::default();
        for (id, s) in &book.sent {
            if s.nonce < acc.next_nonce || !may_land(s.expires_ms, read.finalized.time_ms) {
                continue;
            }
            let claim = s.amount.saturating_add(s.most);
            let c = out.by_nonce.entry(s.nonce).or_insert(0);
            *c = (*c).max(claim);
            let g = Gone { id: *id, to: s.to, amount: s.amount, at_ms: s.at_ms };
            out.all.push((s.nonce, g.clone()));
            if (seen.dropped)(id) {
                out.dropped.entry(s.nonce).or_default().push(g);
            } else {
                out.held.insert(s.nonce);
            }
        }
        out
    }

    /// Lets go of what can no longer matter: drafts and transfers whose
    /// expiry the chain's time passed a day ago.
    fn prune(&self, final_ms: u64) {
        let mut book = self.lock();
        let day = 86_400_000;
        book.drafts.retain(|_, d| final_ms < d.tx.header.expires_at.saturating_add(day));
        book.sent.retain(|_, s| final_ms < s.expires_ms.saturating_add(day));
        let Book { sent, left, .. } = &mut *book;
        left.retain(|id, _| sent.contains_key(id));
    }
}

/// The waiting rows' txIds, to ask this node's pool about ([`say_left`]).
pub fn waiting_ids(rows: &[Transfer]) -> Vec<B32> {
    rows.iter()
        .filter(|t| t.state == TransferState::WaitingForBlock)
        .filter_map(|t| node_api::hex::parse32(&t.id).ok())
        .collect()
}

/// Says on each waiting row why this node's pool let it go, as `left`
/// gives it by txId, when every pool would let it go too: fees past its
/// `maxFee` or a wallet short of its reserve (the shell's code), or its
/// hour over at the next slot ([`crate::words::left_refusal`]). The row
/// still reads waiting, since a block may yet take it until the chain's
/// time ends it. A row the pool let go for any other reason (evicted,
/// another version, a nonce passed, a code a restart's resend met) gets
/// nothing: it may still land.
pub fn say_left(rows: &mut [Transfer], left: &BTreeMap<B32, Dropped>) {
    for t in rows.iter_mut().filter(|t| t.state == TransferState::WaitingForBlock) {
        let Ok(id) = node_api::hex::parse32(&t.id) else { continue };
        let reject = match left.get(&id) {
            Some(Dropped::Inadmissible(r)) => *r,
            Some(Dropped::Expired) => Reject::new(chain_tx::codes::EXPIRED),
            _ => continue,
        };
        // Only the codes every pool shares: [`crate::words::left_words`].
        t.error = crate::words::left_refusal(&reject);
    }
}

/// What the chain and this node's pool say about the transfers sent, for
/// one route's call.
pub struct Seen<'a> {
    /// A block of the read's chain holds it.
    pub on_chain: &'a dyn Fn(&B32) -> bool,
    /// This node's pool let it go: it may still land, through peers that
    /// hold it, until it expires.
    pub dropped: &'a dyn Fn(&B32) -> bool,
}

/// A transfer sent that may still land.
#[derive(Clone, Debug)]
struct Gone {
    id: B32,
    to: [u8; 20],
    amount: u128,
    at_ms: u64,
}

/// The claims of the transfers sent that may still land, and the nonces
/// they are on.
#[derive(Debug, Default)]
struct Outstanding {
    /// Each nonce's claim: the most of its transfers' amount and the most
    /// fee each may take of the wallet's own balance (`Sent::most`).
    by_nonce: BTreeMap<u64, u128>,
    /// The nonces of those this node's pool still holds: a new draft
    /// never takes one.
    held: std::collections::BTreeSet<u64>,
    /// Those this node's pool let go of, by nonce: a new draft may take
    /// one's nonce, and then at most one of the two lands (the C2
    /// review's H2).
    dropped: BTreeMap<u64, Vec<Gone>>,
    /// Every one, held or let go of, with its nonce.
    all: Vec<(u64, Gone)>,
}

impl Outstanding {
    /// What a transfer at `nonce` claiming `claim` comes to with the rest:
    /// the other nonces' claims and the most of this nonce's.
    fn with(&self, nonce: u64, claim: u128) -> u128 {
        let others: u128 =
            self.by_nonce.iter().filter(|(n, _)| **n != nonce).fold(0u128, |t, (_, c)| t.saturating_add(*c));
        others.saturating_add(claim.max(self.by_nonce.get(&nonce).copied().unwrap_or(0)))
    }

    /// The nonce a new draft takes: the lowest at or above the chain's
    /// next that no transfer the pool holds is on. That is a free one, an
    /// expiry's or past every transfer sent, or a dropped transfer's, so
    /// nothing waits behind a gap and no draft is overtaken as it is made
    /// (the C2 review's M-b).
    fn next(&self, chain_next: u64) -> u64 {
        let mut n = chain_next;
        for h in self.held.range(chain_next..) {
            if *h != n {
                break;
            }
            n = n.saturating_add(1);
        }
        n
    }

    /// The transfer a new one to `to` of `amount` at `nonce` takes the
    /// place of: none on a free nonce, or for a resend (one let go of on
    /// it has the same recipient and amount); else the newest let go of on
    /// it (the C2 review's M-c).
    fn replaces(&self, nonce: u64, to: &[u8; 20], amount: u128) -> Option<&Gone> {
        let gone = self.dropped.get(&nonce)?;
        if gone.iter().any(|g| g.to == *to && g.amount == amount) {
            return None;
        }
        gone.iter().max_by_key(|g| (g.at_ms, g.id))
    }

    /// The transfer a new one to `to` of `amount` at `nonce` pays a second
    /// time if both land: the newest with the same recipient and amount
    /// on another nonce, held or let go of (the C2 review's L-a4). One on
    /// the same nonce is a resend: only one of the two lands.
    fn duplicate_of(&self, nonce: u64, to: &[u8; 20], amount: u128) -> Option<&Gone> {
        self.all
            .iter()
            .filter(|(n, g)| *n != nonce && g.to == *to && g.amount == amount)
            .map(|(_, g)| g)
            .max_by_key(|g| (g.at_ms, g.id))
    }
}

/// The wallet this computer's account signs with: an address account's
/// address.
fn wallet_of(read: &ChainRead) -> Result<[u8; 20], ChainApiError> {
    let acc = crate::awards::own_account(read)?;
    acc.address.ok_or_else(|| ChainApiError::BadRequest("an identity's transfers come with identities".into()))
}

fn address_word(a: &[u8; 20]) -> B32 {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// Step 9's sponsor checks on a fee-mode-1 transfer as signed, with its
/// work bound, over the head's state (`api_mode::draft::sponsor_check`):
/// the sponsor they resolve, or the refusal.
pub type SponsorCheck<'a> = &'a dyn Fn(SignedTx, u64) -> Result<Option<Sponsor>, ChainApiError>;

/// A transfer draft's fee mode and allowance (P61 "Fee sponsors"): 3, the
/// default, the wallet's; 1 with `sponsor_ref` an allowance's id. Mode 2
/// needs the sponsor's own signature, which this page's draft doesn't
/// take: API mode's draft does.
fn fee_mode_of(request: &TransferDraftRequest) -> Result<Option<B32>, ChainApiError> {
    let bad = |m: &str| ChainApiError::BadRequest(m.into());
    match (request.fee_mode.unwrap_or(FEE_MODE_SIGNER), request.sponsor_ref.as_deref()) {
        (FEE_MODE_SIGNER, None) => Ok(None),
        (FEE_MODE_SIGNER, Some(_)) => Err(bad("sponsor_ref: only with fee_mode 1")),
        (1, Some(s)) => parse32(s).map(Some).map_err(|_| bad("sponsor_ref: the allowance's id, 0x and 64 hex digits")),
        (1, None) => Err(bad("sponsor_ref: fee mode 1 names the allowance that pays")),
        (2, _) => Err(bad("fee_mode 2 needs the sponsor's own signature: draft it with the chain API's draft")),
        _ => Err(bad("fee_mode: 1 (an allowance pays) or 3 (the wallet pays)")),
    }
}

/// `POST /transfers/draft`, with what the chain and the pool say of the
/// transfers sent (`seen`): the wallet signs with keyType 1. In fee mode 1
/// the allowance pays the fee: `check` runs step 9's sponsor checks first,
/// so one the allowance wouldn't pay is refused with its code before
/// anything is signed, and the wallet's balance need cover only the
/// amount, and the fee as well where the allowance doesn't pay a failure.
pub fn draft(
    books: &Books,
    read: &ChainRead,
    info: &ChainInfo,
    request: &TransferDraftRequest,
    seen: &Seen<'_>,
    check: SponsorCheck<'_>,
) -> Result<TransferDraft, ChainApiError> {
    draft_as(books, read, info, request, SECP256K1, seen, check)
}

/// `draft` for a wallet that signs with `key_type`: 1, or from rule
/// version 9 5 (a P-256 key) or 6 (a passkey) where the rule version lists
/// them, else refused in plain words. The header carries the key type, and
/// the fee counts its signature's work and bytes (`fees::transfer_fees_with`).
pub fn draft_as(
    books: &Books,
    read: &ChainRead,
    info: &ChainInfo,
    request: &TransferDraftRequest,
    key_type: u8,
    seen: &Seen<'_>,
    check: SponsorCheck<'_>,
) -> Result<TransferDraft, ChainApiError> {
    let network_id = info.network_id.ok_or(ChainApiError::Refused(Refusal::not_open()))?;
    let wallet = wallet_of(read)?;
    let to = parse_address(&request.to)?;
    let amount = request.amount.0;
    if amount == 0 {
        return Err(ChainApiError::BadRequest("an amount above 0".into()));
    }
    if to == wallet {
        return Err(refused(Why::ToItself));
    }
    let next_slot = read.head.slot.saturating_add(1);
    let rules = read.schedule.rules_at(next_slot).ok_or(ChainApiError::Unavailable)?;
    if key_type != SECP256K1
        && !(matches!(key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && rules.key_types.contains(&key_type))
    {
        return Err(ChainApiError::BadRequest(crate::api_mode::draft::NO_PASSKEY_WALLETS_WORDS.into()));
    }
    let fee_rules = chain_node::read::fee_rules_of(rules).ok_or(ChainApiError::Unavailable)?;
    let allowance = fee_mode_of(request)?;
    let fee_mode = if allowance.is_some() { 1 } else { FEE_MODE_SIGNER };
    let fees =
        transfer_fees_with(rules, &fee_rules, &read.base_fees, key_type, fee_mode).ok_or(ChainApiError::Unavailable)?;
    let now = read.at_ms;
    let acc = crate::awards::own_account(read)?;
    let out = books.outstanding(read, acc, seen);
    let nonce = out.next(acc.next_nonce);
    let named = |g: &Gone| Replaces { tx_id: h32(&g.id), to: h(&g.to), amount: Amount(g.amount) };
    // Independent facts, both said when both hold: this one may pay an
    // earlier one twice, and may cancel another (the lane, 11 Nov).
    let duplicate_of = out.duplicate_of(nonce, &to, amount).map(named);
    let replaces = out.replaces(nonce, &to, amount).map(named);
    let header = TxHeader {
        rule_version: rules.version,
        principal: ZERO32,
        key_type,
        key_id: address_word(&wallet),
        auth_ref: ZERO32,
        nonce_lane: 0,
        nonce,
        not_before: crate::api_mode::draft::default_not_before(
            now,
            read.head.time_ms,
            now.saturating_add(VALID_MS),
            rules.max_validity_ms,
            0,
        ),
        expires_at: now.saturating_add(VALID_MS),
        eth_ref_number: 0,
        eth_ref_hash: ZERO32,
        fee_mode,
        sponsor_ref: allowance.unwrap_or(ZERO32),
        max_fee: fees.most,
        max_work: fees.max_work,
        tip_per_ru: 0,
    };
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to),
        memo: ZERO32,
    });
    let tx = SignedTx {
        network_id,
        header,
        op_type: code::BALANCE_TRANSFER,
        op_version: 1,
        body: op.to_value(),
        signatures: Vec::new(),
    };
    // Fee mode 1: the allowance's checks, on the transfer as signed.
    let sponsor = match allowance {
        Some(_) => {
            // A stand-in entry 0 of the wallet's key type, as `fees` sizes it.
            let (sig_len, proof_len) = match key_type {
                SECP256K1 => (65, 0),
                KEY_TYPE_P256 => (64, 33),
                _ => (64, crate::api_mode::draft::WEBAUTHN_DRAFT_PROOF),
            };
            let mut signed = tx.clone();
            signed.signatures =
                vec![SigEntry { role: ROLE_SIGNER, key_type, sig: vec![0; sig_len], proof: vec![0; proof_len] }];
            match check(signed, fees.max_work)? {
                Some(Sponsor::Allowance { id, sponsor, pays_failure, .. }) => {
                    Some(DraftSponsor { allowance_id: h32(&id), sponsor: h(&sponsor), pays_failure })
                }
                _ => return Err(ChainApiError::Unavailable),
            }
        }
        None => None,
    };
    // The wallet's own money: the amount, and the fee unless an allowance
    // pays it whatever the outcome.
    let fee_sponsored = matches!(&sponsor, Some(s) if s.pays_failure);
    let from_wallet = if fee_sponsored { amount } else { amount.saturating_add(fees.most) };
    if out.with(nonce, from_wallet) > acc.spendable {
        return Err(refused(if fee_sponsored { Why::OverBalanceFeeSponsored } else { Why::OverBalance }));
    }
    let most = fee_part(&sponsor, fees.most);
    let tx_id = tx.tx_id().map_err(|_| ChainApiError::Unavailable)?;
    let typed_data = typed_data(&tx).ok_or(ChainApiError::Unavailable)?;
    let draft_id = format!("d-{}", &h32(&tx_id)[2..18]);
    let expires = tx.header.expires_at;
    books.prune(read.finalized.time_ms);
    let draft = Draft { tx, tx_id, wallet, key_type, to, amount, most, fee_sponsored, sent_with: None };
    books.lock().drafts.insert(draft_id.clone(), draft);
    Ok(TransferDraft {
        draft_id,
        typed_data,
        tx_id: h32(&tx_id),
        fee: DraftFee { estimate: Amount(fees.estimate), most: Amount(fees.most) },
        expires,
        replaces,
        duplicate_of,
        sponsor,
    })
}

/// What a draft's fee asks of the wallet's own balance: none where an
/// allowance pays it whatever the outcome, else the most it may cost.
fn fee_part(sponsor: &Option<DraftSponsor>, most: u128) -> u128 {
    match sponsor {
        Some(s) if s.pays_failure => 0,
        _ => most,
    }
}

/// What a submit hands the pool, and where its verdict goes.
pub struct ToSend {
    pub draft_id: String,
    pub tx_id: B32,
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

/// `POST /transfers`, up to the pool: the checks before sending, and the
/// signed transaction's bytes. `Ok(Err(id))` is a retry of a draft sent
/// with this signature already, which answers as sent.
pub fn prepare(
    books: &Books,
    read: &ChainRead,
    draft_id: &str,
    signature: &str,
    seen: &Seen<'_>,
) -> Result<Result<ToSend, Submitted>, ChainApiError> {
    prepare_with(books, read, draft_id, signature, None, seen)
}

/// `prepare` with the entry's `proof` (`0x` hex): none for a keyType-1
/// wallet's 65-byte signature; for keyType 5 and 6 a 64-byte `r || s` and
/// its proof, the key's description (5) or a WebAuthnProof (6). The
/// signature must prove the draft's wallet (step 8, chain-tx's
/// `sig::wallet_signer`), else `wrong_signer`.
pub fn prepare_with(
    books: &Books,
    read: &ChainRead,
    draft_id: &str,
    signature: &str,
    proof: Option<&str>,
    seen: &Seen<'_>,
) -> Result<Result<ToSend, Submitted>, ChainApiError> {
    // The signature's shape first, as before: a malformed one is 400
    // whatever the draft.
    let no_proof = || ChainApiError::BadRequest("a passkey's or P-256 key's signature comes with its proof".into());
    let (sig, proof) = match proof {
        None if parse_hex(signature, 64, "a signature").is_ok() => return Err(no_proof()),
        None => (parse_signature(signature)?.to_vec(), Vec::new()),
        Some(p) => (parse_hex(signature, 64, "a signature")?, parse_hex(p, 0, "a proof")?),
    };
    let d = books.lock().drafts.get(draft_id).cloned().ok_or_else(|| refused(Why::DraftUnknown))?;
    match (d.key_type == SECP256K1, proof.is_empty()) {
        (true, false) => {
            return Err(ChainApiError::BadRequest("an Ethereum wallet's signature carries no proof".into()))
        }
        (false, true) => return Err(no_proof()),
        _ => {}
    }
    // What a retry compares: the signature and its proof.
    let signed = [&sig[..], &proof[..]].concat();
    let now = read.at_ms;
    // A block already holds it: it went out, through an earlier submit
    // whose answer didn't come back in time (the C2 review's L8).
    if (seen.on_chain)(&d.tx_id) {
        return Ok(Err(Submitted { id: h32(&d.tx_id) }));
    }
    if let Some(with) = &d.sent_with {
        if *with == signed {
            return Ok(Err(Submitted { id: h32(&d.tx_id) }));
        }
        return Err(refused(Why::DraftUsed));
    }
    if now >= d.tx.header.expires_at {
        return Err(refused(Why::DraftLapsed));
    }
    match chain_tx::sig::wallet_signer(&chain_tx::sig::Native, &d.tx_id, d.key_type, &sig, &proof) {
        Ok(a) if a == d.wallet => {}
        _ => return Err(refused(Why::WrongSigner)),
    }
    let nonce = d.tx.header.nonce;
    let acc = crate::awards::own_account(read)?;
    let out = books.outstanding(read, acc, seen);
    // A block used its nonce, or another transfer sent since that this
    // node's pool still holds has it. One the pool dropped may share it:
    // the draft said so, and at most one of the two lands.
    if nonce < acc.next_nonce || out.held.contains(&nonce) {
        return Err(refused(Why::DraftOvertaken));
    }
    if out.with(nonce, d.amount.saturating_add(d.most)) > acc.spendable {
        return Err(refused(if d.fee_sponsored { Why::NoLongerCoveredFeeSponsored } else { Why::NoLongerCovered }));
    }
    let mut tx = d.tx.clone();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, key_type: d.key_type, sig, proof }];
    let bytes = tx.encode().map_err(|_| ChainApiError::Unavailable)?;
    Ok(Ok(ToSend { draft_id: draft_id.into(), tx_id: d.tx_id, bytes, signature: signed }))
}

/// The pool took `sent`: the draft is used, and the transfer is out.
pub fn record(books: &Books, sent: &ToSend, at_ms: u64) {
    let mut book = books.lock();
    let Some(d) = book.drafts.get_mut(&sent.draft_id) else { return };
    d.sent_with = Some(sent.signature.clone());
    let s = Sent {
        to: d.to,
        amount: d.amount,
        max_fee: d.tx.header.max_fee,
        most: d.most,
        nonce: d.tx.header.nonce,
        at_ms,
        expires_ms: d.tx.header.expires_at,
    };
    book.sent.insert(sent.tx_id, s);
}

/// `0x` hex of `len` bytes (any length but none for 0), named `what` in
/// the refusal.
fn parse_hex(s: &str, len: usize, what: &str) -> Result<Vec<u8>, ChainApiError> {
    let bytes = s.trim().strip_prefix("0x").and_then(chain_tx::hash::unhex);
    match bytes {
        Some(b) if (len == 0 && !b.is_empty()) || (len != 0 && b.len() == len) => Ok(b),
        _ if len == 0 => Err(ChainApiError::BadRequest(format!("{what} is 0x and hex digits"))),
        _ => Err(ChainApiError::BadRequest(format!("{what} is 0x and {} hex digits", 2 * len))),
    }
}

/// A 65-byte signature as `0x` and 130 hex digits.
fn parse_signature(s: &str) -> Result<[u8; 65], ChainApiError> {
    let bad = || ChainApiError::BadRequest("a signature is 0x and 130 hex digits".into());
    let hex = s.trim().strip_prefix("0x").ok_or_else(bad)?;
    if hex.len() != 130 {
        return Err(bad());
    }
    let mut out = [0u8; 65];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// `tx`'s EIP-712 typed data from chain-tx's schema table: its domain, its
/// primary type and every struct that type reaches, and its message, with
/// integers above 32 bits as decimal strings, as wallets take them.
pub fn typed_data(tx: &SignedTx) -> Option<serde_json::Value> {
    // A signed header alone does not establish the operation table.
    if needs_action_rules(tx.op_type, tx.op_version) {
        return None;
    }
    // The richer schema can describe operations before the chain accepts them.
    // Only render additions for a definition that includes the signed pair.
    if chain_tx::devnet::row(tx.op_type).is_some()
        && !chain_tx::versions::definition(tx.header.rule_version)?.runs(tx.op_type, tx.op_version)
    {
        return None;
    }
    if let Some(reg) =
        chain_tx::envelope::wallet_form_registry(&tx.network_id, tx.header.rule_version, tx.op_type, tx.op_version)
            .ok()?
    {
        tx.payload_hash().ok()?;
        return typed_data_in(tx, reg);
    }
    if matches!((tx.op_type, tx.op_version), (0x1106 | 0x1110, 1)) {
        if tx.network_id != chain_tx::ids::NETWORK_ID_CHAIN_1 || !matches!(tx.header.joint_version(), 19 | 20) {
            return None;
        }
        // Validate the complete selected struct before projecting its fields into JSON.
        tx.payload_hash().ok()?;
        return typed_data_in(tx, chain_tx::schema::joint_registry());
    }
    if matches!(tx.op_type, 0x1103 | 0x1109 | 0x110d | 0x1112..=0x1114) {
        let reg =
            chain_tx::envelope::champion_registry(&tx.network_id, tx.header.rule_version, tx.op_type, tx.op_version)?;
        chain_tx::envelope::champion_body(tx.op_type, tx.op_version, &tx.body)?;
        tx.payload_hash().ok()?;
        return typed_data_in(tx, reg);
    }
    typed_data_in(tx, registry())
}

/// Only the checked mixed draft can opt in to this schema. Ordinary callers
/// keep their registry, including when this binary has a future rule table.
pub(crate) fn mixed_typed_data(tx: &SignedTx, rules: &chain_tx::rules::Rules) -> Option<serde_json::Value> {
    use chain_tx::mixed::{MIXED_REQUEST, VERSION};
    if (tx.op_type, tx.op_version) != (MIXED_REQUEST, VERSION)
        || !rules.joint_19()
        || !rules.accepts_op(MIXED_REQUEST, VERSION)
        || tx.header.rule_version != rules.version
        || tx.network_id != rules.network_id
    {
        return None;
    }
    let op = Op::from_value(tx.op_type, &tx.body)?;
    op.check(&tx.header, rules).ok()?;
    typed_data_in(tx, chain_tx::schema::mixed_registry())
}

pub(crate) fn needs_action_rules(code: u16, version: u16) -> bool {
    chain_tx::actions::direct(code)
        || chain_tx::beyond::VERSIONS.contains(&(code, version))
        || chain_tx::actions::HIGH_FILLS.contains(&(code, version))
}

// A later currency may service just the two exits from a retained pair.
// Do not use the mere presence of an earlier form in the table.
pub(crate) fn prior_mirror(code: u16, version: u16, rules: &chain_tx::rules::Rules) -> bool {
    version == 1 && chain_tx::r19_bridge::prior_mirror_exit(code, rules) && rules.accepts_op(code, version)
}

// The original test-clock definition used these bodies before they were
// registered on the first chain. A release build has no such definition.
pub(crate) fn rehearsal_form(code: u16, version: u16, rules: &chain_tx::rules::Rules) -> bool {
    version == 1 && rules.private_full_19() && chain_tx::devnet::row(code).is_some() && rules.accepts_op(code, version)
}

/// Use the registry for the exact network, slot and operation version.
/// Historical tests can still describe their own signed fixtures.
pub(crate) fn registry_for(
    tx: &SignedTx,
    rules: &chain_tx::rules::Rules,
) -> Option<&'static chain_tx::schema::Registry> {
    if chain_tx::actions::active(rules) || prior_mirror(tx.op_type, tx.op_version, rules) {
        return tx.action_registry(rules);
    }
    #[cfg(feature = "test-clock")]
    if let Some(reg) = tx.rehearsal_registry(rules) {
        return Some(reg);
    }
    None
}

/// Resolve the operation from the rules at the next slot. Never use
/// another version's body for a request on this schedule.
pub(crate) fn draft_data(tx: &SignedTx, rules: &chain_tx::rules::Rules) -> Option<serde_json::Value> {
    if needs_action_rules(tx.op_type, tx.op_version) && !rehearsal_form(tx.op_type, tx.op_version, rules) {
        let reg = tx.action_registry(rules)?;
        let op = if tx.op_version == 1 {
            Op::from_value(tx.op_type, &tx.body)?
        } else {
            chain_tx::envelope::wallet_form_draft(rules, tx.op_type, tx.op_version, &tx.body)?
        };
        if (op.code(), op.version()) != (tx.op_type, tx.op_version) {
            return None;
        }
        op.check(&tx.header, rules).ok()?;
        tx.payload_hash().ok()?;
        return typed_data_in(tx, reg);
    }
    if let Some(reg) = registry_for(tx, rules) {
        tx.payload_hash().ok()?;
        return typed_data_in(tx, reg);
    }
    if chain_tx::devnet::row(tx.op_type).is_some()
        && tx.network_id == rules.network_id
        && tx.header.rule_version == rules.version
        && rules.private_full_19()
        && rules.runs(tx.op_type, tx.op_version)
    {
        tx.payload_hash().ok()?;
        return typed_data_in(tx, registry());
    }
    typed_data(tx)
}

/// The isolated paid-ticket fixture has no activation. It exercises three
/// registered payment operations. Its grant entries are never transactions.
pub(crate) fn ticket_payment(rules: &chain_tx::rules::Rules, code: u16, version: u16) -> bool {
    cfg!(feature = "test-clock")
        && matches!((code, version), (0x1016 | 0x1018 | 0x101b, 1))
        && rules.private_ticket_payments()
        && rules.accepts_op(code, version)
}

/// Review a draft at the same slot that selected its schema.
pub(crate) fn review_data(tx: &SignedTx, rules: &chain_tx::rules::Rules) -> Option<serde_json::Value> {
    if chain_tx::actions::active(rules) || needs_action_rules(tx.op_type, tx.op_version) {
        return draft_data(tx, rules);
    }
    #[cfg(feature = "test-clock")]
    if (tx.network_id == chain_tx::actions::NET && rules.joint_19())
        || (tx.network_id == rules.network_id
            && tx.header.rule_version == rules.version
            && ticket_payment(rules, tx.op_type, tx.op_version))
    {
        return draft_data(tx, rules);
    }
    typed_data(tx)
}

fn typed_data_in(tx: &SignedTx, reg: &chain_tx::schema::Registry) -> Option<serde_json::Value> {
    let primary = tx.primary_type()?;
    let mut types = Map::new();
    types.insert(
        "EIP712Domain".into(),
        json!([
            { "name": "name", "type": "string" },
            { "name": "version", "type": "string" },
            { "name": "salt", "type": "bytes32" }
        ]),
    );
    let mut todo = vec![primary];
    while let Some(name) = todo.pop() {
        if types.contains_key(name) {
            continue;
        }
        let fields = reg.fields(name)?;
        let members: Vec<serde_json::Value> =
            fields.iter().map(|(n, t)| json!({ "name": n, "type": t.eip712_name() })).collect();
        types.insert(name.into(), serde_json::Value::Array(members));
        todo.extend(fields.iter().filter_map(|(_, t)| t.struct_name()));
    }
    // A variant body's typed data is its case's struct (SERVING_GRANT's).
    let body = tx.payload()?.clone();
    let message = json_in(reg, &Ty::Struct(primary), &Value::Struct(vec![tx.header.to_value(), body]))?;
    Some(json!({
        "domain": {
            "name": chain_tx::envelope::DOMAIN_NAME,
            "version": chain_tx::envelope::DOMAIN_VERSION,
            "salt": h32(&tx.network_id),
        },
        "primaryType": primary,
        "types": types,
        "message": message,
    }))
}

/// What a fee-mode-2 sponsor's wallet signs (P61 "Fee sponsors: rule
/// version 11"): `SponsorApproval(bytes32 txId,uint128 maxFee)` as EIP-712
/// typed data in the transaction's domain. Its digest is chain-tx's
/// `sponsor::approval_digest`, which step 8 recovers the sponsor from.
pub fn approval_typed_data(network_id: &B32, tx_id: &B32, max_fee: u128) -> Option<serde_json::Value> {
    let primary = "SponsorApproval";
    let fields = registry().fields(primary)?;
    let members: Vec<serde_json::Value> =
        fields.iter().map(|(n, t)| json!({ "name": n, "type": t.eip712_name() })).collect();
    let message = json_of(&Ty::Struct(primary), &Value::Struct(vec![Value::b32(tx_id), Value::Uint(max_fee)]))?;
    Some(json!({
        "domain": {
            "name": chain_tx::envelope::DOMAIN_NAME,
            "version": chain_tx::envelope::DOMAIN_VERSION,
            "salt": h32(network_id),
        },
        "primaryType": primary,
        "types": {
            "EIP712Domain": [
                { "name": "name", "type": "string" },
                { "name": "version", "type": "string" },
                { "name": "salt", "type": "bytes32" }
            ],
            primary: members,
        },
        "message": message,
    }))
}

/// A schema value as a wallet's typed-data JSON.
fn json_of(t: &Ty, v: &Value) -> Option<serde_json::Value> {
    json_in(registry(), t, v)
}

fn json_in(reg: &chain_tx::schema::Registry, t: &Ty, v: &Value) -> Option<serde_json::Value> {
    Some(match (t, v) {
        (Ty::Uint(n), Value::Uint(x)) if *n <= 32 => json!(*x as u64),
        (Ty::Uint(_), Value::Uint(x)) => json!(x.to_string()),
        (Ty::Int(n), Value::Int(x)) if *n <= 32 => json!(*x as i64),
        (Ty::Int(_), Value::Int(x)) => json!(x.to_string()),
        (Ty::Bool, Value::Bool(b)) => json!(*b),
        (Ty::Address | Ty::BytesN(_) | Ty::Bytes(_), Value::Bytes(b)) => json!(h(b)),
        (Ty::Str(_), Value::Str(s)) => json!(s),
        (Ty::List(inner, _) | Ty::Set(inner, _), Value::List(items)) => {
            serde_json::Value::Array(items.iter().map(|i| json_in(reg, inner, i)).collect::<Option<Vec<_>>>()?)
        }
        (Ty::Opt(inner), v) => json_in(reg, inner, v)?,
        (Ty::Struct(name), Value::Struct(values)) => {
            let fields = reg.fields(name)?;
            if fields.len() != values.len() {
                return None;
            }
            let mut m = Map::new();
            for ((n, ft), fv) in fields.iter().zip(values) {
                m.insert((*n).into(), json_in(reg, ft, fv)?);
            }
            serde_json::Value::Object(m)
        }
        _ => return None,
    })
}
