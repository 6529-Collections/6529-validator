//! This node's own joins to the chain's candidate list (CHAIN-SPEC 8.1 at
//! the reference, rule version 2's join rules, "What nodes submit"):
//! the duty that sends an own account's daily grant as an AUTH kind 2 and
//! an own lapsed account's rejoin as an AUTH kind 3, with nothing for the
//! holder to sign.
//!
//! **When.** Once a slot and once a head move, while the node follows the
//! chain and the join rules hold at the next slot
//! (`Rules::grant_join_open`: rule version 2 or more, on $fake6529;
//! [`next_slot`]), judged on the head's state:
//! - **Kind 2, a join by the daily grant.** Each grant this computer's keys
//!   sign under on the daily roster for the current cycle (the daily node's
//!   own Roster_N names each key's grant, P53's pick for its identity, so
//!   the identity is on the daily roster for the current cycle) whose
//!   `authVersion` is above the account's on the chain, or which has none,
//!   and whose account's source isn't CHAIN. That is a join, or a rotation
//!   that keeps one of this computer's keys. A CHAIN account (a chain
//!   authorization of its own, or a chain leave) can't be joined by a grant
//!   (0x2C1C): it is said once and left. The source is read once the
//!   head's state holds rule version 2's records; until then (the slots
//!   before the activation's first block) the pool, which judges the next
//!   slot after its system work, decides.
//! - **Kind 3, a rejoin by the key.** An account one of this computer's
//!   keys is NAMED for, off the candidate list (the lapse sweep took it
//!   off), with a counted vote since its last authorization or rejoin
//!   (`lastVoteMs` above `authorizedMs`), and no kind 2 to send for it
//!   now. The lowest own NAMED key whose signer signs, signs `rejoinDigest`
//!   for the next slot's day, once a day; on a later day it signs again.
//!   One that hasn't voted since can't rejoin (0x2C1F) until a new
//!   authorization seats it: that is said once.
//!
//! **Sending.** The item goes into this node's own pool (`Cx::add_own`),
//! which judges it at the next slot as a block's first item and publishes
//! it once it holds it. Each later slot it is offered again: a copy the
//! pool holds costs nothing, and while it waits it is published again
//! every [`RESEND_SLOTS`] slots. The p2p host sends the same bytes at most
//! once an hour, so a publish that reached no peer is made again and one
//! that went out is in effect hourly.
//!
//! **Stopping.** Once the head's state shows it applied (the account at
//! the grant's `authVersion`; the account back on the list), the item is
//! done and said once; a newer authorization in its place is said too. A
//! refusal is said once with its code and the item isn't offered again
//! until the chain's day or its TDH day changes, or another item takes its
//! place (a newer grant, a rejoin's next day); a grant kept refused leaves
//! the account's rejoin free to go. Two refusals only wait: 0x0382
//! PENDING_CAP, the pool can't judge or take it now, and the pool's 0x2C14
//! AUTH_VERSION (field 3), which holds another item of the account (an
//! older day's rejoin until the next head drops it, or a newer grant
//! someone else sent).
//!
//! Not here: the spec's rule that every node also relays other accounts'
//! grants and revokes, and its own account's grant "whatever the daily
//! roster says" while the account is on the candidate list (a revoke, or a
//! rotation made while the identity is off the daily roster, after a
//! stolen key's double vote): this node sends only a pick on the daily
//! roster, so such an account lapses at its lease instead.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chain_exec::error::ExecError;
use chain_exec::typed::{self, AuthSource, KeyAuth, Meta, Source, ValidatorAuth};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::codes::{Reject, AUTH_GRANT_CLOSED, AUTH_VERSION, PENDING_CAP};
use chain_tx::consensus::{encode_grant_item, encode_rejoin_item, Authorization, GrantAuthorization, Rejoin};
use chain_tx::hash::{address_word, keccak256, B32};
use chain_tx::schedule::Schedule;

use super::duties::{Duty, Shared, Signature, Signer};
use super::inbox::Peer;
use super::ports::{Cx, Follow};
use crate::engine::Engine;
use crate::shell::items::{wrap, Kind};
use crate::shell::{Added, Refused};
use crate::store::Store;

/// The grants this computer's keys sign under on the daily roster for the
/// current cycle, in the Authorization form RosterFile v2 seats them by
/// (`grant_roster::authorization_of`): the daily node's.
pub type Picks = Arc<dyn Fn() -> Vec<Authorization> + Send + Sync>;

/// Where the joiner's notes go: the node's log.
pub type Notes = Box<dyn FnMut(&Note) + Send>;

/// An own item still waiting is published again after this many slots: an
/// epoch at the launch values.
pub const RESEND_SLOTS: u64 = 8;

/// What an own item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// A daily grant's join (kind 2): its wallet, whose address account it
    /// seats, and its `authVersion`.
    Grant { wallet: [u8; 20], auth_version: u64 },
    /// A rejoin (kind 3): the account, the own key that signs, the day.
    Rejoin { account: B32, key_id: B32, day: u32 },
}

impl What {
    /// The account it is for.
    pub fn account(&self) -> B32 {
        match self {
            What::Grant { wallet, .. } => address_word(wallet),
            What::Rejoin { account, .. } => *account,
        }
    }
}

/// What the joiner did or found, each said once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The pool took it and sends it.
    Sent(What),
    /// The head's state shows it applied.
    Applied(What),
    /// A newer authorization of the account is on the chain in its place:
    /// the account at a higher `authVersion` than the grant's, or back on
    /// the list at a higher one than when the rejoin went out.
    Overtaken(What),
    /// Refused with the chain's code: not offered again until the chain's
    /// day or its TDH day changes, or another item takes its place.
    Refused { what: What, reject: Reject },
    /// The pool can't take it now (0x0382), or holds another item of the
    /// account (0x2C14): offered again each slot.
    Waits { what: What, reject: Reject },
    /// The account's source is CHAIN: its daily grant can't join it.
    Closed { wallet: [u8; 20] },
    /// The key's signer refused the rejoin's signature: a stopped key.
    Unsigned { what: What, why: String },
    /// The account is off the list with a key of this computer's NAMED,
    /// and no vote of it counted since its last authorization or rejoin:
    /// no rejoin can be due (0x2C1F) until a new authorization seats it.
    /// Said once an authorization or rejoin.
    NoVote { account: B32 },
}

/// The head at the next slot, as the joiner reads it.
pub struct At<'a> {
    /// The head's post-state.
    pub head: &'a dyn StateView,
    /// The next slot, and its day.
    pub slot: u64,
    pub day: u32,
    /// The join rules at the next slot.
    pub open: bool,
    /// The head's state holds rule version 2's AuthSource records: its
    /// slot's rules write them (`Rules::auth_source_on`).
    pub sourced: bool,
    /// The clock is trusted: only then does a key sign.
    pub may_sign: bool,
}

/// The slot an item is judged at, as the pool judges it (`shell::port`):
/// the later of fork choice's slot and the one after the head's; its day,
/// `cycleDay`, a block's there (chain-exec's AUTH reads the same); whether
/// the join rules hold there; and whether the head's own slot's rules
/// write AuthSource. `None` for a slot past the schedule.
pub fn next_slot(sched: &Schedule, now_slot: u64, head_slot: u64) -> Option<(u64, u32, bool, bool)> {
    let slot = now_slot.max(head_slot.checked_add(1)?);
    let open = sched.rules_at(slot)?.grant_join_open();
    let day = u32::try_from(sched.cycle_day(slot)?).ok()?;
    let sourced = sched.rules_at(head_slot)?.auth_source_on();
    Some((slot, day, open, sourced))
}

/// What the joiner does with an item.
pub trait Hands {
    /// The own key's rejoin signature; `None` when no signer holds the key.
    fn sign_rejoin(&self, key_id: &B32, account: &B32, day: u32) -> Option<Result<Signature, String>>;
    /// The own pool's verdict on an AuthPoolItem; `None` with no pool.
    fn add_own(&mut self, wrapped: Vec<u8>) -> Option<Result<Added, Refused>>;
    /// Publish an AuthPoolItem the pool holds, again.
    fn publish(&mut self, wrapped: Vec<u8>);
}

/// An own item in the pool.
#[derive(Clone, Debug)]
struct Out {
    what: What,
    /// The AuthPoolItem.
    wrapped: Vec<u8>,
    /// The slot it was last published in.
    sent_slot: u64,
    /// The account's `authVersion` on the chain when it went out.
    version: u64,
}

/// A refusal kept: the chain's day and TDH day it came on, and its code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kept {
    day: u32,
    tdh_day: u32,
    reject: Reject,
}

/// The joiner's state from slot to slot: its own items in the pool by
/// account, the refusals it keeps by item id, and what it has said. Each
/// map holds at most a few entries an own account.
#[derive(Debug, Default)]
pub struct Sender {
    out: BTreeMap<B32, Out>,
    refused: BTreeMap<B32, Kept>,
    waits: BTreeSet<B32>,
    closed: BTreeSet<B32>,
    unsigned: BTreeSet<(B32, u32)>,
    /// Each account [`Note::NoVote`] was said of, with the `authorizedMs`
    /// it was said at.
    no_vote: BTreeMap<B32, u64>,
    /// The rejoins signed, by account, key and day: signed once a day.
    signed: BTreeMap<(B32, B32, u32), Vec<u8>>,
}

/// `R` at `key`, when the key holds one.
fn opt<R: typed::Record, V: StateView + ?Sized>(view: &V, key: &[u8]) -> Result<Option<R>, ExecError> {
    if !records::exists(view, key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<R, _>(view, key)?))
}

/// The two refusals that only wait (the module doc): the pool's, never a
/// check's.
fn waits(r: &Reject) -> bool {
    r.code == PENDING_CAP || *r == Reject::field(AUTH_VERSION, 3, 0)
}

impl Sender {
    pub fn new() -> Sender {
        Sender::default()
    }

    /// The own items in the pool, by account.
    pub fn out(&self) -> impl Iterator<Item = &What> + '_ {
        self.out.values().map(|o| &o.what)
    }

    /// One slot's work (the module doc): `picks` the daily node's grants,
    /// `own` this computer's keys. A record that doesn't read ends the
    /// slot's work where it is; the next slot reads again.
    pub fn slot(&mut self, at: &At<'_>, picks: &[Authorization], own: &[B32], hands: &mut dyn Hands) -> Vec<Note> {
        let mut notes = Vec::new();
        let _ = self.step(at, picks, own, hands, &mut notes);
        notes
    }

    fn step(
        &mut self,
        at: &At<'_>,
        picks: &[Authorization],
        own: &[B32],
        hands: &mut dyn Hands,
        notes: &mut Vec<Note>,
    ) -> Result<(), ExecError> {
        if !at.open {
            // Outside the join rules no kind 2 or 3 is taken: nothing of
            // this node's waits for a block.
            self.out.clear();
            return Ok(());
        }
        let head = at.head;
        let va = |account: &B32| opt::<ValidatorAuth, _>(head, &keys::validator_auth(account));
        let tdh_day = opt::<Meta, _>(head, &keys::meta())?.map_or(0, |m| m.tdh_cycle_current);
        let kept_today = |k: Option<&Kept>| k.is_some_and(|k| k.day == at.day && k.tdh_day == tdh_day);
        // 1. What the head's state shows applied, or a newer authorization
        // in its place.
        let mut done = Vec::new();
        for (account, o) in &self.out {
            let Some(v) = va(account)? else { continue };
            let note = match o.what {
                What::Grant { auth_version, .. } if v.auth_version == auth_version => Some(Note::Applied(o.what)),
                What::Grant { auth_version, .. } if v.auth_version > auth_version => Some(Note::Overtaken(o.what)),
                What::Rejoin { .. } if v.candidate_at != 0 && v.auth_version == o.version => {
                    Some(Note::Applied(o.what))
                }
                What::Rejoin { .. } if v.candidate_at != 0 => Some(Note::Overtaken(o.what)),
                _ => None,
            };
            if let Some(n) = note {
                done.push((*account, n));
            }
        }
        for (account, n) in done {
            self.out.remove(&account);
            notes.push(n);
        }
        // 2. What to send: an account's grant first, the highest
        // authVersion of its picks, then the rejoins. A grant kept refused
        // today stays out of the way of its account's rejoin.
        let mut wants: BTreeMap<B32, (What, Vec<u8>, u64)> = BTreeMap::new();
        let mut held_refused: BTreeSet<B32> = BTreeSet::new();
        let mut best: BTreeMap<B32, &Authorization> = BTreeMap::new();
        for a in picks {
            if GrantAuthorization::of(a).is_none() {
                continue;
            }
            let e = best.entry(address_word(&a.wallet)).or_insert(a);
            if a.auth_version > e.auth_version {
                *e = a;
            }
        }
        for (account, a) in best {
            let Some(g) = GrantAuthorization::of(a) else { continue };
            let v = va(&account)?;
            if v.as_ref().is_some_and(|v| v.auth_version >= g.auth_version) {
                continue;
            }
            if at.sourced {
                if AuthSource::source(head, &account)? == Source::Chain {
                    if self.closed.insert(account) {
                        notes.push(Note::Closed { wallet: a.wallet });
                    }
                    continue;
                }
                self.closed.remove(&account);
            }
            let Ok(item) = encode_grant_item(&g) else { continue };
            let id = keccak256(&wrap(Kind::Auth, &item));
            if kept_today(self.refused.get(&id)) {
                held_refused.insert(id);
                continue;
            }
            let version = v.map_or(0, |v| v.auth_version);
            wants.insert(account, (What::Grant { wallet: a.wallet, auth_version: g.auth_version }, item, version));
        }
        let mut keys_of: BTreeMap<B32, Vec<B32>> = BTreeMap::new();
        let mut sorted = own.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        for kid in sorted {
            let Some(k) = opt::<KeyAuth, _>(head, &keys::key_auth(&kid))? else { continue };
            if k.status == KeyAuth::NAMED {
                keys_of.entry(k.account).or_default().push(kid);
            }
        }
        for (account, kids) in keys_of {
            if wants.contains_key(&account) || !at.may_sign {
                continue;
            }
            let Some(v) = va(&account)? else { continue };
            if v.candidate_at != 0 {
                continue;
            }
            if v.last_vote_ms <= v.authorized_ms {
                if self.no_vote.insert(account, v.authorized_ms) != Some(v.authorized_ms) {
                    notes.push(Note::NoVote { account });
                }
                continue;
            }
            // The same day's rejoin is the same item: it is signed once, by
            // whichever own key signed it first.
            let today = self.signed.iter().find(|((a, _, d), _)| *a == account && *d == at.day);
            if let Some(((_, key_id, _), item)) = today {
                wants.insert(
                    account,
                    (What::Rejoin { account, key_id: *key_id, day: at.day }, item.clone(), v.auth_version),
                );
                continue;
            }
            for key_id in kids {
                let what = What::Rejoin { account, key_id, day: at.day };
                match hands.sign_rejoin(&key_id, &account, at.day) {
                    None => {}
                    Some(Err(why)) => {
                        if self.unsigned.insert((key_id, at.day)) {
                            notes.push(Note::Unsigned { what, why });
                        }
                    }
                    Some(Ok(signature)) => {
                        let item = encode_rejoin_item(&Rejoin { account, key_id, day: at.day, signature });
                        self.signed.insert((account, key_id, at.day), item.clone());
                        wants.insert(account, (what, item, v.auth_version));
                        break;
                    }
                }
            }
        }
        // 3. Own items no longer wanted are let go: the pool keeps or drops
        // them by its own judging. With the clock untrusted no rejoin is
        // signed, and those out keep their place. Refusals of items no
        // longer wanted go.
        let ids: BTreeMap<B32, B32> =
            wants.iter().map(|(a, (_, item, _))| (*a, keccak256(&wrap(Kind::Auth, item)))).collect();
        if at.may_sign {
            self.out.retain(|a, _| wants.contains_key(a));
            let wanted: BTreeSet<B32> = ids.values().copied().chain(held_refused).collect();
            self.refused.retain(|id, _| wanted.contains(id));
            self.waits.retain(|id| wanted.contains(id));
            self.signed.retain(|(a, _, d), _| *d == at.day && wants.contains_key(a));
        } else {
            self.out.retain(|a, o| wants.contains_key(a) || matches!(o.what, What::Rejoin { .. }));
        }
        self.unsigned.retain(|(_, d)| *d >= at.day);
        // 4. Each offered to the pool.
        for (account, (what, item, version)) in wants {
            let wrapped = wrap(Kind::Auth, &item);
            let id = ids[&account];
            let held = self.out.get(&account).is_some_and(|o| o.wrapped == wrapped);
            let kept = self.refused.get(&id).copied();
            if kept_today(kept.as_ref()) {
                continue;
            }
            match hands.add_own(wrapped.clone()) {
                None => {}
                Some(Ok(_)) => {
                    self.waits.remove(&id);
                    self.refused.remove(&id);
                    match self.out.get_mut(&account).filter(|_| held) {
                        Some(o) => {
                            if at.slot >= o.sent_slot.saturating_add(RESEND_SLOTS) {
                                o.sent_slot = at.slot;
                                hands.publish(wrapped);
                            }
                        }
                        None => {
                            self.out.insert(account, Out { what, wrapped, sent_slot: at.slot, version });
                            notes.push(Note::Sent(what));
                        }
                    }
                }
                Some(Err(r)) if waits(&r.reject) => {
                    if self.waits.insert(id) {
                        notes.push(Note::Waits { what, reject: r.reject });
                    }
                }
                Some(Err(r)) => {
                    // Only this item leaves: another of the account's own,
                    // which the pool may still hold, keeps its place.
                    if held {
                        self.out.remove(&account);
                    }
                    self.waits.remove(&id);
                    if kept.is_none_or(|k| k.reject != r.reject) {
                        let note = match what {
                            // A CHAIN source the head's state couldn't show
                            // yet: said once, as the pre-check says it.
                            What::Grant { wallet, .. } if r.reject.code == AUTH_GRANT_CLOSED => {
                                self.closed.insert(account).then_some(Note::Closed { wallet })
                            }
                            _ => Some(Note::Refused { what, reject: r.reject }),
                        };
                        notes.extend(note);
                    }
                    self.refused.insert(id, Kept { day: at.day, tdh_day, reject: r.reject });
                }
            }
        }
        Ok(())
    }
}

/// The joiner duty on the engine: [`Sender`] once a slot and once a head
/// move, after the voter.
pub struct Joiner {
    picks: Picks,
    notes: Notes,
    sender: Sender,
    /// The head and the next slot it last ran for.
    last: Option<(B32, u64)>,
}

impl Joiner {
    pub fn new(picks: Picks, notes: Notes) -> Joiner {
        Joiner { picks, notes, sender: Sender::new(), last: None }
    }

    pub fn sender(&self) -> &Sender {
        &self.sender
    }
}

/// [`Hands`] over a pass's context and the duties' signers.
struct CxHands<'c, 'a, C> {
    cx: &'c mut Cx<'a, C>,
    signer: &'c Signer,
}

impl<C> Hands for CxHands<'_, '_, C> {
    fn sign_rejoin(&self, key_id: &B32, account: &B32, day: u32) -> Option<Result<Signature, String>> {
        self.signer.key(key_id).map(|k| k.sign_rejoin(account, day).map_err(|e| e.0))
    }

    fn add_own(&mut self, wrapped: Vec<u8>) -> Option<Result<Added, Refused>> {
        self.cx.add_own(wrapped)
    }

    fn publish(&mut self, wrapped: Vec<u8>) {
        if let Some(net) = self.cx.net() {
            net.publish_pool(vec![wrapped]);
        }
    }
}

impl<S: Store + Send> Duty<Engine<S, Peer>> for Joiner {
    /// Never due on its own: it runs in the duties' step, once a slot and
    /// once a head move.
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        // Judged on a head the node is still catching up to, an item could
        // be one the chain applied already.
        if *cx.following() != Follow::Following {
            return;
        }
        let e = cx.chain;
        let tree = e.tree();
        let Some(head_slot) = tree.slot_of(&tree.head()) else { return };
        let Some((slot, day, open, sourced)) = next_slot(e.sched(), cx.now.slot, head_slot) else { return };
        if self.last == Some((tree.head(), slot)) {
            return;
        }
        self.last = Some((tree.head(), slot));
        let picks = if open { (self.picks)() } else { Vec::new() };
        let own: Vec<B32> = shared.signer.key_ids().copied().collect();
        let at = At { head: tree.head_state(), slot, day, open, sourced, may_sign: cx.now.may_sign };
        let mut hands = CxHands { cx, signer: &shared.signer };
        for n in self.sender.slot(&at, &picks, &own, &mut hands) {
            (self.notes)(&n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::typed::BlsKey;
    use chain_state::State;
    use chain_tx::codes::{AUTH_NO_TDH, REJOIN_DAY};
    use chain_tx::consensus::AuthKey;
    use chain_tx::hash::ZERO32;

    const DAY: u32 = 20_770;

    type Verdict = Box<dyn FnMut(&[u8]) -> Option<Result<Added, Refused>>>;

    /// The pool and the signers as a test sets them: the pool's verdict by
    /// the item, every offer and publish kept, each signature counted.
    struct Fake {
        verdict: Verdict,
        offered: Vec<Vec<u8>>,
        published: Vec<Vec<u8>>,
        signed: std::cell::Cell<u32>,
        stopped: bool,
    }

    fn taken() -> Verdict {
        Box::new(|w: &[u8]| Some(Ok(Added { tx_id: keccak256(w), eligible_ms: 0 })))
    }

    fn refused(code: u16) -> Verdict {
        Box::new(move |_: &[u8]| Some(Err(Refused::new(Reject::field(code, 1, 0)))))
    }

    /// The pool's own 0x2C14: it holds another item of the account.
    fn pool_holds() -> Verdict {
        Box::new(|_: &[u8]| Some(Err(Refused::new(Reject::field(AUTH_VERSION, 3, 0)))))
    }

    fn takes() -> Fake {
        Fake::with(taken())
    }

    impl Fake {
        fn with(verdict: Verdict) -> Fake {
            Fake { verdict, offered: vec![], published: vec![], signed: 0.into(), stopped: false }
        }
    }

    impl Hands for Fake {
        fn sign_rejoin(&self, key_id: &B32, account: &B32, day: u32) -> Option<Result<Signature, String>> {
            if *key_id == [0xee; 32] {
                return None;
            }
            self.signed.set(self.signed.get() + 1);
            if self.stopped {
                return Some(Err("the key is stopped".into()));
            }
            let mut s = [0u8; 96];
            s[..32].copy_from_slice(&chain_tx::consensus::rejoin_digest(&[7; 32], account, day));
            s[32..64].copy_from_slice(key_id);
            Some(Ok(s))
        }
        fn add_own(&mut self, wrapped: Vec<u8>) -> Option<Result<Added, Refused>> {
            self.offered.push(wrapped.clone());
            (self.verdict)(&wrapped)
        }
        fn publish(&mut self, wrapped: Vec<u8>) {
            self.published.push(wrapped);
        }
    }

    fn at(head: &State, slot: u64, day: u32) -> At<'_> {
        At { head, slot, day, open: true, sourced: true, may_sign: true }
    }

    /// A daily grant of wallet `w` at `version`, one key.
    fn grant(w: u8, version: u64) -> Authorization {
        Authorization {
            wallet: [w; 20],
            principal: ZERO32,
            auth_version: version,
            ref_block_number: 7,
            ref_block_hash: [9; 32],
            machine_group: ZERO32,
            keys: vec![AuthKey { pubkey: [w; 48], share: 1, pop: [3; 96] }],
            limited_key: None,
            wallet_signature: [4; 65],
        }
    }

    fn grant_item(a: &Authorization) -> Vec<u8> {
        wrap(Kind::Auth, &encode_grant_item(&GrantAuthorization::of(a).unwrap()).unwrap())
    }

    fn rejoin_item(h: &Fake, account: B32, key_id: B32, day: u32) -> Vec<u8> {
        let signature = h.sign_rejoin(&key_id, &account, day).unwrap().unwrap();
        wrap(Kind::Auth, &encode_rejoin_item(&Rejoin { account, key_id, day, signature }))
    }

    fn seat(s: &mut State, account: &B32, va: ValidatorAuth) {
        typed::put(s, &keys::validator_auth(account), &va).unwrap();
    }

    fn named(s: &mut State, key_id: &B32, account: &B32, status: u8) {
        let k = KeyAuth { account: *account, pubkey: BlsKey([1; 48]), share: 1, status, changed_day: 0, index: 0 };
        typed::put(s, &keys::key_auth(key_id), &k).unwrap();
    }

    /// An account the lapse sweep took off the list, which voted after its
    /// last authorization.
    fn lapsed() -> ValidatorAuth {
        ValidatorAuth {
            auth_version: 1,
            keys: 1,
            listed: 1,
            authorized_ms: 100,
            last_vote_ms: 200,
            ..Default::default()
        }
    }

    /// Kind 2: an account with no ValidatorAuth joins by its grant. The
    /// pool takes it once (said once); each later slot it is offered again
    /// as a copy, and published again every RESEND_SLOTS slots while it
    /// waits; once the head's state holds the grant's authVersion it is
    /// done, said once, and offered no more.
    #[test]
    fn a_grant_joins_and_stops_once_applied() {
        let mut s = State::new();
        let g = grant(0xa1, 3);
        let (mut j, mut h) = (Sender::new(), takes());
        let notes = j.slot(&at(&s, 10, DAY), std::slice::from_ref(&g), &[], &mut h);
        let what = What::Grant { wallet: [0xa1; 20], auth_version: 3 };
        assert_eq!(notes, vec![Note::Sent(what)]);
        assert_eq!(h.offered, vec![grant_item(&g)]);
        for slot in 11..=18 {
            assert!(j.slot(&at(&s, slot, DAY), std::slice::from_ref(&g), &[], &mut h).is_empty());
        }
        assert_eq!(h.offered.len(), 9, "offered each slot");
        assert_eq!(h.published, vec![grant_item(&g)], "published again at slot 18 alone");
        // A block applied it: authVersion 3 on the chain.
        seat(&mut s, &address_word(&[0xa1; 20]), ValidatorAuth { auth_version: 3, candidate_at: 1, ..lapsed() });
        assert_eq!(j.slot(&at(&s, 19, DAY), std::slice::from_ref(&g), &[], &mut h), vec![Note::Applied(what)]);
        assert!(j.slot(&at(&s, 20, DAY), &[g], &[], &mut h).is_empty());
        assert_eq!(h.offered.len(), 9, "nothing offered once applied");
        assert_eq!(j.out().count(), 0);
    }

    /// Kind 2 needs an authVersion above the chain's, a source other than
    /// CHAIN (said once: no grant joins it), and the join rules; a pick
    /// with a principal is no grant. Of an account's two picks, the higher
    /// authVersion goes.
    #[test]
    fn a_grant_goes_only_above_the_chains_version_and_never_to_a_chain_account() {
        let mut s = State::new();
        let (a, b, c) = (grant(0xa1, 2), grant(0xb2, 5), grant(0xc3, 4));
        // a's account is at its grant's authVersion already; b's holds a
        // chain authorization of its own, so it reads CHAIN.
        seat(&mut s, &address_word(&[0xa1; 20]), ValidatorAuth { auth_version: 2, ..lapsed() });
        typed::put(
            &mut s,
            &keys::auth_source(&address_word(&[0xa1; 20])),
            &AuthSource { source: AuthSource::GRANT, ..Default::default() },
        )
        .unwrap();
        seat(&mut s, &address_word(&[0xb2; 20]), ValidatorAuth { auth_version: 1, ..lapsed() });
        let mut h = takes();
        let mut j = Sender::new();
        let mut c_older = c.clone();
        c_older.auth_version = 3;
        let mut identity = grant(0xd4, 1);
        identity.principal = [5; 32];
        let picks = [a, b, c_older, c.clone(), identity];
        let notes = j.slot(&at(&s, 10, DAY), &picks, &[], &mut h);
        assert_eq!(
            notes,
            vec![Note::Closed { wallet: [0xb2; 20] }, Note::Sent(What::Grant { wallet: [0xc3; 20], auth_version: 4 })]
        );
        assert_eq!(h.offered, vec![grant_item(&c)]);
        assert!(j.slot(&at(&s, 11, DAY), &picks, &[], &mut h).is_empty(), "CHAIN said once");
        // Outside the join rules nothing is offered, and nothing waits.
        let closed = At { open: false, ..at(&s, 12, DAY) };
        assert!(j.slot(&closed, &picks, &[], &mut h).is_empty());
        assert_eq!((h.offered.len(), j.out().count()), (2, 0));
    }

    /// A refusal is said once and the item isn't offered again until the
    /// chain's day or its TDH day changes. Then it is offered again, and the
    /// same refusal isn't said again. The pool's 0x0382 and 0x2C14 only
    /// wait: said once, offered each slot.
    #[test]
    fn a_refusal_stops_the_item_until_its_day_changes_and_a_wait_only_waits() {
        let mut s = State::new();
        let g = std::slice::from_ref(&grant(0xa1, 3)).to_vec();
        let (mut j, mut h) = (Sender::new(), Fake::with(refused(AUTH_NO_TDH)));
        let what = What::Grant { wallet: [0xa1; 20], auth_version: 3 };
        let no_tdh = Reject::field(AUTH_NO_TDH, 1, 0);
        assert_eq!(j.slot(&at(&s, 10, DAY), &g, &[], &mut h), vec![Note::Refused { what, reject: no_tdh }]);
        assert!(j.slot(&at(&s, 11, DAY), &g, &[], &mut h).is_empty());
        assert_eq!(h.offered.len(), 1, "not offered again the same day");
        // The chain's TDH day moves on: offered again, refused the same way,
        // not said again.
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        assert!(j.slot(&at(&s, 12, DAY), &g, &[], &mut h).is_empty());
        assert_eq!(h.offered.len(), 2);
        // The next day the pool can't take it now: it waits, said once.
        let full = Reject::field(PENDING_CAP, 1, 0);
        h.verdict = refused(PENDING_CAP);
        assert_eq!(j.slot(&at(&s, 13, DAY + 1), &g, &[], &mut h), vec![Note::Waits { what, reject: full }]);
        assert!(j.slot(&at(&s, 14, DAY + 1), &g, &[], &mut h).is_empty());
        assert_eq!(h.offered.len(), 4, "offered each slot while it waits");
        h.verdict = taken();
        assert_eq!(j.slot(&at(&s, 15, DAY + 1), &g, &[], &mut h), vec![Note::Sent(what)]);
    }

    /// Kind 3: an own NAMED key's account off the list with a vote since
    /// its last authorization rejoins, signed by its lowest own NAMED key
    /// for the next slot's day, once a day; the next day it is signed
    /// again. Back on the list it is done.
    #[test]
    fn a_lapsed_account_rejoins_by_its_own_key_once_a_day() {
        let mut s = State::new();
        let account = [0xaa; 32];
        let (k1, k2, other) = ([0x11; 32], [0x22; 32], [0x33; 32]);
        seat(&mut s, &account, lapsed());
        named(&mut s, &k2, &account, KeyAuth::NAMED);
        named(&mut s, &k1, &account, KeyAuth::NAMED);
        // Neither the local key the chain dropped nor a key the
        // computer does not know adds any weight.
        named(&mut s, &other, &[0xbb; 32], KeyAuth::DROPPED);
        seat(&mut s, &[0xbb; 32], lapsed());
        let (mut j, mut h) = (Sender::new(), takes());
        let own = [k2, other, [0x44; 32], k1];
        let what = What::Rejoin { account, key_id: k1, day: DAY };
        assert_eq!(j.slot(&at(&s, 10, DAY), &[], &own, &mut h), vec![Note::Sent(what)]);
        let first = rejoin_item(&h, account, k1, DAY);
        assert_eq!(h.offered, vec![first.clone()]);
        let signs = h.signed.get();
        assert!(j.slot(&at(&s, 11, DAY), &[], &own, &mut h).is_empty());
        assert_eq!(h.signed.get(), signs, "signed once a day");
        assert_eq!(h.offered.last(), Some(&first));
        // The next day: signed again, for that day.
        let next = What::Rejoin { account, key_id: k1, day: DAY + 1 };
        assert_eq!(j.slot(&at(&s, 12, DAY + 1), &[], &own, &mut h), vec![Note::Sent(next)]);
        assert_eq!(h.offered.last(), Some(&rejoin_item(&h, account, k1, DAY + 1)));
        // Back on the list.
        seat(&mut s, &account, ValidatorAuth { candidate_at: 5, authorized_ms: 300, ..lapsed() });
        assert_eq!(j.slot(&at(&s, 13, DAY + 1), &[], &own, &mut h), vec![Note::Applied(next)]);
        let offered = h.offered.len();
        assert!(j.slot(&at(&s, 14, DAY + 1), &[], &own, &mut h).is_empty());
        assert_eq!(h.offered.len(), offered);
    }

    /// No rejoin without a vote since the last authorization or rejoin
    /// (the rejoin rules' wait; said once), while still on the list, with
    /// the clock
    /// untrusted, or for a key no signer here holds; a stopped key's
    /// refusal is said once a day. An account with a grant to send sends
    /// the grant instead.
    #[test]
    fn a_rejoin_waits_for_a_vote_and_gives_way_to_a_grant() {
        let mut s = State::new();
        let account = address_word(&[0xa1; 20]);
        let k = [0x11; 32];
        named(&mut s, &k, &account, KeyAuth::NAMED);
        // Seated by its daily grant: GRANT.
        typed::put(
            &mut s,
            &keys::auth_source(&account),
            &AuthSource { source: AuthSource::GRANT, ..Default::default() },
        )
        .unwrap();
        let mut h = takes();
        let mut j = Sender::new();
        // No vote since it last joined: said once, nothing sent; still on
        // the list: nothing at all.
        seat(&mut s, &account, ValidatorAuth { last_vote_ms: 100, ..lapsed() });
        assert_eq!(j.slot(&at(&s, 10, DAY), &[], &[k], &mut h), vec![Note::NoVote { account }]);
        assert!(j.slot(&at(&s, 10, DAY + 1), &[], &[k], &mut h).is_empty(), "said once");
        seat(&mut s, &account, ValidatorAuth { candidate_at: 3, ..lapsed() });
        assert!(j.slot(&at(&s, 10, DAY), &[], &[k], &mut h).is_empty());
        seat(&mut s, &account, lapsed());
        let untrusted = At { may_sign: false, ..at(&s, 11, DAY) };
        assert!(j.slot(&untrusted, &[], &[k], &mut h).is_empty());
        assert_eq!(h.signed.get(), 0, "nothing signed");
        named(&mut s, &[0xee; 32], &[0xcc; 32], KeyAuth::NAMED);
        seat(&mut s, &[0xcc; 32], lapsed());
        assert!(j.slot(&at(&s, 12, DAY), &[], &[[0xee; 32]], &mut h).is_empty(), "no signer for it");
        assert!(h.offered.is_empty());
        h.stopped = true;
        let what = What::Rejoin { account, key_id: k, day: DAY };
        let said = j.slot(&at(&s, 13, DAY), &[], &[k], &mut h);
        assert_eq!(said, vec![Note::Unsigned { what, why: "the key is stopped".into() }]);
        assert!(j.slot(&at(&s, 14, DAY), &[], &[k], &mut h).is_empty(), "said once a day");
        h.stopped = false;
        // A newer grant of the account goes in the rejoin's place.
        let g = grant(0xa1, 2);
        let notes = j.slot(&at(&s, 15, DAY), std::slice::from_ref(&g), &[k], &mut h);
        assert_eq!(notes, vec![Note::Sent(What::Grant { wallet: [0xa1; 20], auth_version: 2 })]);
        assert_eq!(h.offered, vec![grant_item(&g)]);
    }

    /// A new day's rejoin the pool can't take beside the old day's, still
    /// held (0x2C14), waits, and goes once the pool lets the old one go. A
    /// day's rejoin the pool refuses (0x2C1D) is said once.
    #[test]
    fn a_new_days_rejoin_waits_for_the_old_one_to_leave_the_pool() {
        let mut s = State::new();
        let account = [0xaa; 32];
        let k = [0x11; 32];
        seat(&mut s, &account, lapsed());
        named(&mut s, &k, &account, KeyAuth::NAMED);
        let (mut j, mut h) = (Sender::new(), takes());
        assert_eq!(j.slot(&at(&s, 10, DAY), &[], &[k], &mut h).len(), 1);
        h.verdict = pool_holds();
        let what = What::Rejoin { account, key_id: k, day: DAY + 1 };
        let held = Reject::field(AUTH_VERSION, 3, 0);
        assert_eq!(j.slot(&at(&s, 11, DAY + 1), &[], &[k], &mut h), vec![Note::Waits { what, reject: held }]);
        h.verdict = taken();
        assert_eq!(j.slot(&at(&s, 12, DAY + 1), &[], &[k], &mut h), vec![Note::Sent(what)]);
        h.verdict = refused(REJOIN_DAY);
        let late = What::Rejoin { account, key_id: k, day: DAY + 2 };
        let notes = j.slot(&at(&s, 13, DAY + 2), &[], &[k], &mut h);
        assert_eq!(notes, vec![Note::Refused { what: late, reject: Reject::field(REJOIN_DAY, 1, 0) }]);
        assert!(j.slot(&at(&s, 14, DAY + 2), &[], &[k], &mut h).is_empty());
    }

    /// The slot an item is judged at is the pool's: the later of fork
    /// choice's slot and the one after the head's, with that slot's day and
    /// rules; a head of the day before reads the next slot's day, as a
    /// block there does. The source is read only once the head's own slot
    /// writes AuthSource.
    #[test]
    fn the_next_slot_is_the_pools_with_its_day_and_rules() {
        use chain_tx::rules::{Rules, DAY_MS, JOIN_RULE_VERSION};
        use chain_tx::schedule::Entry;
        let nid = [7; 32];
        // Entry 0's day is its issuance's first.
        let d0 = Rules::v1(nid).issuance_start_day;
        let t0 = u64::from(d0) * DAY_MS;
        let per_day = DAY_MS / u64::from(Rules::v1(nid).slot_ms);
        let s = Schedule::new(
            vec![
                Entry::new(1, Rules::v1(nid).params(), 0, t0),
                Entry::new(JOIN_RULE_VERSION, vec![], per_day, t0 + DAY_MS),
            ],
            nid,
        );
        assert!(s.check().is_empty(), "{:?}", s.check());
        // The head on day DAY's last slot, fork choice there too: the next
        // slot is day DAY + 1's first, where rule version 2 starts.
        let last = per_day - 1;
        assert_eq!(next_slot(&s, last, last), Some((per_day, d0 + 1, true, false)));
        // Fork choice ahead of the head: its slot.
        assert_eq!(next_slot(&s, per_day + 5, last), Some((per_day + 5, d0 + 1, true, false)));
        // A head under rule version 2: sourced.
        assert_eq!(next_slot(&s, per_day + 5, per_day + 1), Some((per_day + 5, d0 + 1, true, true)));
        // Before: rule version 1, closed.
        assert_eq!(next_slot(&s, 3, 2), Some((3, d0, false, false)));
        assert_eq!(next_slot(&s, 3, u64::MAX), None);
    }

    /// A grant kept refused today leaves the account free for its rejoin by
    /// its own key; the grant is tried again on the next day.
    #[test]
    fn a_refused_grant_leaves_the_rejoin_free() {
        let mut s = State::new();
        let account = address_word(&[0xa1; 20]);
        let k = [0x11; 32];
        seat(&mut s, &account, lapsed());
        typed::put(
            &mut s,
            &keys::auth_source(&account),
            &AuthSource { source: AuthSource::GRANT, ..Default::default() },
        )
        .unwrap();
        named(&mut s, &k, &account, KeyAuth::NAMED);
        let g = grant(0xa1, 2);
        let gi = grant_item(&g);
        let mut h = Fake::with(Box::new(move |w: &[u8]| {
            if w == gi.as_slice() {
                Some(Err(Refused::new(Reject::field(chain_tx::codes::AUTH_REF_BLOCK, 3, 0))))
            } else {
                Some(Ok(Added { tx_id: keccak256(w), eligible_ms: 0 }))
            }
        }));
        let mut j = Sender::new();
        let gw = What::Grant { wallet: [0xa1; 20], auth_version: 2 };
        let notes = j.slot(&at(&s, 10, DAY), std::slice::from_ref(&g), &[k], &mut h);
        assert_eq!(
            notes,
            vec![Note::Refused { what: gw, reject: Reject::field(chain_tx::codes::AUTH_REF_BLOCK, 3, 0) }]
        );
        let rejoin = What::Rejoin { account, key_id: k, day: DAY };
        assert_eq!(j.slot(&at(&s, 11, DAY), std::slice::from_ref(&g), &[k], &mut h), vec![Note::Sent(rejoin)]);
        assert_eq!(h.offered.last(), Some(&rejoin_item(&h, account, k, DAY)));
        assert!(j.slot(&at(&s, 12, DAY), std::slice::from_ref(&g), &[k], &mut h).is_empty());
        // The next day the grant goes first again, refused the same way and
        // not said again; from the next slot the day's rejoin goes.
        assert!(j.slot(&at(&s, 13, DAY + 1), std::slice::from_ref(&g), &[k], &mut h).is_empty());
        let notes = j.slot(&at(&s, 14, DAY + 1), std::slice::from_ref(&g), &[k], &mut h);
        assert_eq!(notes, vec![Note::Sent(What::Rejoin { account, key_id: k, day: DAY + 1 })]);
    }

    /// A stopped key's signer refuses: the account's next own NAMED key
    /// signs instead, and its item stands for the day once the first key
    /// is back.
    #[test]
    fn the_next_own_key_signs_when_the_first_is_stopped() {
        struct OneStopped(Fake);
        impl Hands for OneStopped {
            fn sign_rejoin(&self, key_id: &B32, account: &B32, day: u32) -> Option<Result<Signature, String>> {
                if *key_id == [0x11; 32] {
                    return Some(Err("the key is stopped".into()));
                }
                self.0.sign_rejoin(key_id, account, day)
            }
            fn add_own(&mut self, wrapped: Vec<u8>) -> Option<Result<Added, Refused>> {
                self.0.add_own(wrapped)
            }
            fn publish(&mut self, wrapped: Vec<u8>) {
                self.0.publish(wrapped)
            }
        }
        let mut s = State::new();
        let account = [0xaa; 32];
        let (k1, k2) = ([0x11; 32], [0x22; 32]);
        seat(&mut s, &account, lapsed());
        named(&mut s, &k1, &account, KeyAuth::NAMED);
        named(&mut s, &k2, &account, KeyAuth::NAMED);
        let (mut j, mut h) = (Sender::new(), OneStopped(takes()));
        let notes = j.slot(&at(&s, 10, DAY), &[], &[k1, k2], &mut h);
        let first = What::Rejoin { account, key_id: k1, day: DAY };
        let second = What::Rejoin { account, key_id: k2, day: DAY };
        assert_eq!(notes, vec![Note::Unsigned { what: first, why: "the key is stopped".into() }, Note::Sent(second)]);
        assert_eq!(h.0.offered, vec![rejoin_item(&h.0, account, k2, DAY)]);
        // The first key resumed the same day: the day's rejoin is reused,
        // nothing signed again.
        let mut free = takes();
        assert!(j.slot(&at(&s, 11, DAY), &[], &[k1, k2], &mut free).is_empty());
        assert_eq!(free.signed.get(), 0, "the day's item reused");
        assert_eq!(free.offered, vec![rejoin_item(&h.0, account, k2, DAY)]);
    }

    /// Before the head's state holds rule version 2's records, a genesis
    /// account reads CHAIN there (a ValidatorAuth and no AuthSource), though
    /// the activation writes GRANT at the next slot: the grant goes to the
    /// pool, which judges after it. A pool refusing 0x2C1C says Closed.
    #[test]
    fn before_the_records_the_pool_decides_the_source() {
        let mut s = State::new();
        let account = address_word(&[0xa1; 20]);
        seat(&mut s, &account, ValidatorAuth { auth_version: 1, candidate_at: 2, ..lapsed() });
        let g = grant(0xa1, 2);
        let mut j = Sender::new();
        let unsourced = At { sourced: false, ..at(&s, 10, DAY) };
        let mut h = takes();
        let gw = What::Grant { wallet: [0xa1; 20], auth_version: 2 };
        assert_eq!(j.slot(&unsourced, std::slice::from_ref(&g), &[], &mut h), vec![Note::Sent(gw)]);
        let mut j = Sender::new();
        let mut h = Fake::with(refused(AUTH_GRANT_CLOSED));
        assert_eq!(
            j.slot(&unsourced, std::slice::from_ref(&g), &[], &mut h),
            vec![Note::Closed { wallet: [0xa1; 20] }]
        );
        // Sourced, the same account reads CHAIN: said already, not again.
        assert!(j.slot(&at(&s, 11, DAY), std::slice::from_ref(&g), &[], &mut h).is_empty());
        assert_eq!(h.offered.len(), 1);
    }

    /// A newer authorization on the chain in the grant's place is said as
    /// such, not as this grant applied; a rejoin brought back by a newer
    /// authorization the same. An untrusted clock leaves an own rejoin in
    /// its place, said once.
    #[test]
    fn a_newer_authorization_in_its_place_is_said_as_such() {
        let mut s = State::new();
        let g = grant(0xa1, 3);
        let (mut j, mut h) = (Sender::new(), takes());
        let gw = What::Grant { wallet: [0xa1; 20], auth_version: 3 };
        assert_eq!(j.slot(&at(&s, 10, DAY), std::slice::from_ref(&g), &[], &mut h), vec![Note::Sent(gw)]);
        seat(&mut s, &address_word(&[0xa1; 20]), ValidatorAuth { auth_version: 4, candidate_at: 1, ..lapsed() });
        assert_eq!(j.slot(&at(&s, 11, DAY), std::slice::from_ref(&g), &[], &mut h), vec![Note::Overtaken(gw)]);
        // A rejoin out, the clock untrusted for a slot: kept, not sent again.
        let account = [0xaa; 32];
        let k = [0x11; 32];
        seat(&mut s, &account, lapsed());
        named(&mut s, &k, &account, KeyAuth::NAMED);
        let rw = What::Rejoin { account, key_id: k, day: DAY };
        assert_eq!(j.slot(&at(&s, 12, DAY), &[], &[k], &mut h), vec![Note::Sent(rw)]);
        assert!(j.slot(&At { may_sign: false, ..at(&s, 13, DAY) }, &[], &[k], &mut h).is_empty());
        assert!(j.slot(&at(&s, 14, DAY), &[], &[k], &mut h).is_empty(), "the same item, not sent again");
        assert_eq!(j.out().count(), 1);
        seat(&mut s, &account, ValidatorAuth { auth_version: 2, candidate_at: 4, authorized_ms: 300, ..lapsed() });
        assert_eq!(j.slot(&at(&s, 15, DAY), &[], &[k], &mut h), vec![Note::Overtaken(rw)]);
    }
}
