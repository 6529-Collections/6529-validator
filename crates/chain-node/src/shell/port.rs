//! The shell on the driver: [`ShellPort`] is the driver's mempool port
//! (`TxPort`) and pool (`Pool`) over the engine, and [`EngineAt`] is the
//! engine's head at the next slot, as the shell judges against it.
//!
//! **Judging.** Each call builds the head as chain-block's frame reads a
//! parent, from the engine's own reads: the tree's head and its state,
//! the schedule, the TDH lists, the roster lists through the store and the
//! BLS checks. The next slot is the later of fork choice's slot and the
//! one after the head's. Its prefix, the slot step and system work
//! (`frame::judge::NextSlot`), is kept from call to call while the head
//! and the slot stay, so system work runs once a head and slot, and each
//! item's check stacks its own overlay on the prefix's state. No borrow of
//! the engine's state outlives a call. An AUTH item's checks 6 to 10 run
//! first, then checks 1 to 5 with 4 and 5's answers kept in the port's
//! [`SigMemo`] (`shell::sigs`), so each answer is computed once while the
//! pools hold its item (`sm::mempool::pools`' flood analysis).
//!
//! **A list** gets its verdict through the network side ([`list_gossip`]):
//! Accept when it is transactions only (rc.20) and brought every one, each
//! the first copy this node took, and the shell holds them all after it,
//! so gossipsub forwards it whole; Ignore otherwise, the shell publishing
//! what it brought as its own lists, and always for a list with no ticket,
//! which the network can't forward; Reject for a list 6.5 refuses whole
//! (`Shell::list_from`).
//! Each call ends by publishing the shell's new lists, and each of the
//! node's own transactions still held whose last send was
//! [`OWN_AGAIN_MS`](crate::shell::run::OWN_AGAIN_MS) ago, alone
//! (`Shell::take_own_again`), one `publish_pool` a list; then by offering
//! again, one `resend_pool` a list, each list this node took first
//! [`AGAIN_MS`](crate::shell::run::AGAIN_MS) ago whose items it still
//! holds, as it came: the network may not have carried it on
//! (`Shell::take_again`).
//!
//! **After a restart**, the own transactions own.log shows held are
//! offered again ([`Shell::resend`]) by the shell's first head or tick
//! that can judge them: the driver's first pass, unless the head can't be
//! judged yet.

use std::collections::BTreeSet;

use chain_block::codec::{Block, SEC_AUTH, SEC_FAULTS, SEC_TXS};
use chain_block::frame::judge::NextSlot;
use chain_block::frame::{slot_step, Inputs, Parent};
use chain_exec::nonce;
use chain_state::{Diff, Overlay, State};
use chain_tx::codes::{Reject, PENDING_CAP};
use chain_tx::consensus::{decode_auth_item_under, decode_fault_item, encode_fault_item, AuthItem, Evidence};
use chain_tx::envelope;
use chain_tx::hash::{keccak256, B32};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;

use super::items::Kind;
use super::run::{AtNext, BlockItems, ListVerdict, Shell};
use super::sigs::{Kept, SigMemo};
use super::{Added, OwnEvent, OwnTx, Picked, Refused, Room};
use crate::driver::chain::{DoubleProposal, Gossip};
use crate::driver::inbox::{Peer, TxList};
use crate::driver::ports::{Cx, HeadMove, Now, Pool, TxPort};
use crate::engine::import::ordered;
use crate::engine::lists::Rosters;
use crate::engine::Engine;
use crate::sm::mempool::{key_epoch, Namespace, Tx};
use crate::store::Store;

// The engine supplies parent history only within this borrow. One trial
// represents one complete candidate, never a succession of unrelated calls.
type Trial = Result<Result<(), Reject>, chain_exec::ExecError>;
type Project<'a> = dyn Fn(&Diff, &Diff, &[&[u8]], bool) -> Result<Option<Vec<Trial>>, chain_exec::ExecError> + 'a;

/// The engine's head at the next slot.
pub struct EngineAt<'a> {
    parent: &'a Parent<'a>,
    inp: &'a Inputs<'a, Native>,
    next: &'a NextSlot,
    /// The prefix's state: each check stacks on it.
    base: Overlay<'a, State>,
    /// The PoP answers; a held item's are pinned.
    memo: &'a SigMemo,
    project: &'a Project<'a>,
}

impl EngineAt<'_> {
    fn scratch(&self) -> Overlay<'_, Overlay<'_, State>> {
        Overlay::new(&self.base)
    }

    fn needs_history(&self, bytes: &[u8]) -> bool {
        envelope::admit(bytes, self.next.rules())
            .is_ok_and(|a| ordered::needs_history_under(self.next.rules(), a.tx.op_type, a.tx.op_version))
    }
}

impl AtNext for EngineAt<'_> {
    fn slot_ms(&self) -> u64 {
        self.next.time_ms()
    }

    fn rules(&self) -> &Rules {
        self.next.rules()
    }

    /// TXS's bytes resource (1) and RU resource (2).
    fn base_fees(&self) -> (u128, u128) {
        let fee = |id: u8| self.next.base_fees().iter().find(|(r, _)| *r == id).map_or(0, |(_, f)| *f);
        (fee(1), fee(2))
    }

    fn envelope(&self, signed_tx: &[u8]) -> Option<Result<Tx, Reject>> {
        let a = match envelope::admit(signed_tx, self.next.rules()) {
            Ok(a) => a,
            Err(r) => return Some(Err(r)),
        };
        let h = &a.tx.header;
        // P61 "Private groups" (6.5): a group's epoch key spends no Nonce
        // record; its commit and proposals take its group's key-epoch slots.
        let (ns, nonce) = if h.is_epoch_key() {
            match &a.op {
                Op::KeyEpochCommit(_) => key_epoch::slot_of(&h.principal, h.nonce, None),
                Op::KeyEpochProposal(o) => key_epoch::slot_of(&h.principal, h.nonce, Some(o.index)),
                // Step 5 lets key type 4 sign those two alone.
                _ => return None,
            }
        } else {
            let (principal, key_id, lane) = nonce::namespace(&self.base, &a).ok()?;
            (Namespace { principal, key_id, lane: u8::try_from(lane).ok()? }, h.nonce)
        };
        Some(Ok(Tx {
            tx_id: a.tx_id,
            ns,
            nonce,
            max_fee: h.max_fee,
            tip_per_ru: h.tip_per_ru,
            bytes: u32::try_from(a.size).ok()?,
            max_work: h.max_work,
            expires_at: h.expires_at,
        }))
    }

    fn next_nonce(&self, ns: &Namespace) -> Option<u64> {
        // P61 "Private groups" (6.5): a key-epoch slot's next is its group's
        // epoch, or the slot after the epoch's proposals; 0 for a handle
        // with no group, whose entries admission refuses (0x2510).
        if key_epoch::is_slot(ns) {
            let at = chain_exec::private_groups::epoch_and_proposals(&self.base, &ns.principal).ok()?;
            return Some(key_epoch::next_of(ns, at));
        }
        nonce::expected(&self.base, &ns.principal, &ns.key_id, u32::from(ns.lane)).ok()
    }

    fn admit(&self, lower: &[&[u8]], signed_tx: &[u8]) -> Option<Result<(), Reject>> {
        let rules = self.next.rules();
        if rules.joint_19() && (!lower.is_empty() || self.needs_history(signed_tx)) {
            // Only an empty prefix has the exact state that ordered_txs
            // will read for this transaction. Check admission before
            // opening history, but never use the result as authority.
            // A lower transaction may change signer or approval records.
            if lower.is_empty() {
                let at = chain_exec::Block { height: self.parent.height.checked_add(1)?, time_ms: self.slot_ms() };
                match chain_exec::tx::admit_listed(&self.base, signed_tx, rules, &at, self.inp.secp) {
                    Ok(_) => {}
                    Err(chain_exec::Fail::Rule(r)) => return Some(Err(r)),
                    Err(chain_exec::Fail::Stop(_)) => return None,
                }
            }
            let mut items = Vec::with_capacity(lower.len() + 1);
            items.extend_from_slice(lower);
            items.push(signed_tx);
            let empty = Diff::default();
            if let Some(mut results) = (self.project)(&empty, &empty, &items, true).ok()? {
                if results.len() != items.len() {
                    return None;
                }
                let target = results.pop()?;
                // As on the ordinary path, a refused predecessor is left
                // out. A failed read makes this judgment unavailable.
                if results.iter().any(Result::is_err) {
                    return None;
                }
                return target.ok();
            }
        }
        let mut o = self.scratch();
        let mut ru = 0;
        for l in lower {
            // A lower nonce that fails here is left out: its own judging
            // says why.
            let _ = self.next.tx(&mut o, self.parent, self.inp, l, true, &mut ru).ok()?;
        }
        self.next.tx(&mut o, self.parent, self.inp, signed_tx, true, &mut ru).ok()
    }

    fn auth(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        let it = match decode_auth_item_under(item, self.next.rules()) {
            Ok(it) => it,
            Err(r) => return Some(Err(r)),
        };
        let mut o = self.scratch();
        // A kind 1 cheapest first, as chain-exec's pool checks go: checks 6
        // to 10 with no signature, then checks 1 to 5 with 4 and 5's
        // answers kept (`shell::sigs`), then the whole item as a block's
        // first, checks 11 and 12 among it, its PoPs looked up. A block
        // runs 1 to 5 first, so a refusal's code can differ from a block's;
        // it stays this node's. A kind 2 or 3, read only while the join
        // rules run, goes to the whole item at once, its PoPs looked up.
        if let AuthItem::Authorization(a) = &it {
            if let Err(r) = self.next.auth_account(&o, self.parent, self.inp, a).ok()? {
                return Some(Err(r));
            }
            let mut answers = self.memo.answers();
            if let Err(r) = self.next.auth_signatures(&o, self.parent, self.inp, a, &mut answers).ok()? {
                return Some(Err(r));
            }
        }
        self.next.auth(&mut o, self.parent, self.inp, &it, &mut self.next.renewals()).ok()
    }

    /// A kind 1's checks 6 to 10; a kind 2 or 3 has no first look short of
    /// the whole item, which `auth` runs.
    fn auth_first(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        match decode_auth_item_under(item, self.next.rules()) {
            Ok(AuthItem::Authorization(a)) => self.next.auth_account(&self.scratch(), self.parent, self.inp, &a).ok(),
            Ok(_) => Some(Ok(())),
            Err(r) => Some(Err(r)),
        }
    }

    fn fault(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        let ev = match decode_fault_item(item) {
            Ok(e) => e,
            Err(r) => return Some(Err(r)),
        };
        let mut o = self.scratch();
        let mut b = self.next.faults_block(self.parent, self.inp).ok()?;
        self.next.fault(&mut o, self.parent, self.inp, &mut b, &ev).ok()
    }

    fn held(&self, kind: Kind, id: &B32, item: &[u8]) {
        if kind == Kind::Auth {
            self.memo.pin_item(self.next.rules(), self.inp.start.domain.domain(), *id, item);
        }
    }

    fn in_order(&self, auth: &[&[u8]], faults: &[&[u8]], txs: &[&[u8]]) -> Option<[Vec<bool>; 3]> {
        let mut o = self.scratch();
        // One block's AUTH items share its renewal meter (8.1).
        let mut renewals = self.next.renewals();
        let mut ok_a = Vec::with_capacity(auth.len());
        for it in auth {
            let pass = match decode_auth_item_under(it, self.next.rules()) {
                Ok(a) => passes(self.next.auth(&mut o, self.parent, self.inp, &a, &mut renewals)),
                Err(_) => false,
            };
            ok_a.push(pass);
        }
        let auth_prefix = (self.next.rules().joint_19() && !txs.is_empty()).then(|| o.diff().clone());
        let mut b = self.next.faults_block(self.parent, self.inp).ok()?;
        let mut ok_f = Vec::with_capacity(faults.len());
        for it in faults {
            let pass = match decode_fault_item(it) {
                Ok(e) => passes(self.next.fault(&mut o, self.parent, self.inp, &mut b, &e)),
                Err(_) => false,
            };
            ok_f.push(pass);
        }
        let mut missing = false;
        if let Some(auth) = auth_prefix {
            match (self.project)(&auth, o.diff(), txs, false) {
                Ok(Some(results)) if results.len() == txs.len() => {
                    return Some([ok_a, ok_f, results.into_iter().map(passes).collect()]);
                }
                Ok(None) => {}
                // Never downgrade a transaction that needs branch history.
                // Unrelated transactions can still be judged on this prefix.
                Ok(Some(_)) | Err(_) => missing = true,
            }
        }
        let mut ru = 0;
        let mut ok_t = Vec::with_capacity(txs.len());
        for t in txs {
            if missing && self.needs_history(t) {
                ok_t.push(false);
                continue;
            }
            ok_t.push(passes(self.next.tx(&mut o, self.parent, self.inp, t, false, &mut ru)));
        }
        Some([ok_a, ok_f, ok_t])
    }
}

/// Whether one item passes where a pick runs it: a refusal fails it, and so
/// does a run that stops (`ExecError`), which fails that item alone. Before,
/// one such item emptied the whole pick, every AUTH, FAULTS and TXS item
/// with it, at every slot it stayed in the pools. The pick asks again past
/// the items that fail, on a fresh overlay (`Shell::pick`).
fn passes<T, E>(run: Result<Result<T, E>, chain_exec::ExecError>) -> bool {
    matches!(run, Ok(Ok(_)))
}

/// The driver's mempool port and pool: the shell, and the next slot's
/// prefix it keeps while the head and the slot stay.
pub struct ShellPort {
    shell: Shell,
    next: Option<(B32, u64, NextSlot)>,
    /// AUTH's signature checks' answers, kept across heads.
    sigs: SigMemo,
    /// What the proposer's own block refused, by id, on a head at a slot:
    /// held back from picks there (`Pool::refused`).
    held_back: Option<(B32, u64, BTreeSet<B32>)>,
}

impl ShellPort {
    /// The port over a shell just opened: own.log's held transactions go
    /// out again at the first head or tick that can be judged.
    pub fn new(shell: Shell) -> ShellPort {
        ShellPort { shell, next: None, sigs: SigMemo::default(), held_back: None }
    }

    pub fn shell(&self) -> &Shell {
        &self.shell
    }

    /// The signature checks' kept answers.
    pub fn sigs(&self) -> &SigMemo {
        &self.sigs
    }
}

/// `f` on the engine's head at `slot`, or at the slot after the head's if
/// that is later; `None` when the head can't be judged now (a slot step
/// or system work that stops, or a head the tree doesn't hold).
fn with_at<S: Store, R>(
    cache: &mut Option<(B32, u64, NextSlot)>,
    sigs: &SigMemo,
    e: &Engine<S, Peer>,
    slot: u64,
    f: impl FnOnce(&EngineAt<'_>) -> R,
) -> Option<R> {
    let tree = e.tree();
    let head = tree.head();
    let parent = tree.parent(&head, tree.head_state())?;
    let rosters = Rosters(e.store());
    let bls = Kept { bls: e.bls(), memo: sigs };
    let inp = Inputs { sched: e.sched(), tdh: e.tdh(), rosters: &rosters, bls: &bls, secp: &Native, start: e.start() };
    let slot = slot.max(parent.slot.checked_add(1)?);
    if !matches!(cache, Some((r, s, _)) if *r == head && *s == slot) {
        let step = match e.steps().get(&head, slot) {
            Some(s) => s.clone(),
            None => slot_step(&parent, slot, &inp).ok()?,
        };
        let next = NextSlot::new(&parent, &step, &inp).ok()?.ok()?;
        *cache = Some((head, slot, next));
    }
    let (_, _, next) = cache.as_ref()?;
    let base = next.state(&parent).ok()?;
    let history = ordered::PoolHistory::new(e, &parent, slot, &inp).ok()?;
    let project = |auth: &Diff, faults: &Diff, raw: &[&[u8]], nonce_free: bool| {
        history.run(raw, |selected| {
            let Some(selected) = selected else { return Ok(None) };
            let full = Inputs { rosters: selected.rosters, ..inp };
            next.ordered_txs(
                &parent,
                &full,
                auth,
                faults,
                raw,
                nonce_free,
                selected.timeline,
                selected.opening,
                selected.archive,
            )
            .map(Some)
        })
    };
    let at = EngineAt { parent: &parent, inp: &inp, next, base, memo: sigs, project: &project };
    Some(f(&at))
}

/// A block's AUTH, FAULTS and TXS items, from the store's bytes.
fn block_items<S: Store>(e: &Engine<S, Peer>, root: &B32) -> Option<BlockItems> {
    let bytes = e.store().block_bytes(root).ok()??;
    let b = Block::decode(&bytes).ok()?;
    let items = |id: u16| b.body.section(id).map(|s| s.items.clone()).unwrap_or_default();
    Some(BlockItems {
        root: *root,
        slot: b.header.slot,
        auth: items(SEC_AUTH),
        faults: items(SEC_FAULTS),
        txs: items(SEC_TXS),
    })
}

/// A list's verdict for the network side. Accept forwards the list, so a
/// node passes on what it took (rc.20; before, every list was Ignore and
/// stopped at the first node).
pub fn list_gossip(v: ListVerdict) -> Gossip {
    match v {
        ListVerdict::Accept => Gossip::Accept,
        ListVerdict::Ignore => Gossip::Ignore,
        ListVerdict::Reject(_) => Gossip::Reject,
    }
}

/// The shell's key for a peer.
fn peer_key(p: &Peer) -> B32 {
    match p {
        Peer::Own => [0; 32],
        Peer::Net(id) => keccak256(id.as_bytes()),
    }
}

impl ShellPort {
    fn publish<C>(&mut self, cx: &mut Cx<'_, C>) {
        let lists = self.shell.take_list_items();
        let again = self.shell.take_again(cx.now.ms);
        let own_again = self.shell.take_own_again(cx.now.ms);
        if let Some(net) = cx.net() {
            for items in lists.into_iter().chain(own_again) {
                net.publish_pool(items);
            }
            for items in again {
                net.resend_pool(items);
            }
        }
    }
}

impl<S: Store + Send> Pool<Engine<S, Peer>> for ShellPort {
    fn add_own(&mut self, chain: &Engine<S, Peer>, now: Now, item: Vec<u8>) -> Result<Added, Refused> {
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, chain, now.slot, |at| shell.add_own(at, now.ms, &item))
            .unwrap_or_else(|| Err(Refused::new(Reject::new(PENDING_CAP))))
    }

    fn pick(&mut self, chain: &Engine<S, Peer>, now: Now, slot: u64, room: &Room) -> Picked {
        let head = chain.tree().head();
        let none = BTreeSet::new();
        let back = match &self.held_back {
            Some((h, s, ids)) if *h == head && *s == slot => ids,
            _ => &none,
        };
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, chain, slot, |at| shell.pick_without(at, now.ms, room, back))
            .unwrap_or_default()
    }

    fn refused(&mut self, chain: &Engine<S, Peer>, _: Now, slot: u64, section: u16, item: &[u8], _: Reject) {
        self.shell.count_block_refusal();
        let Some(id) = self.shell.held_id(section, item) else { return };
        let head = chain.tree().head();
        match &mut self.held_back {
            Some((h, s, ids)) if *h == head && *s == slot => {
                ids.insert(id);
            }
            _ => self.held_back = Some((head, slot, BTreeSet::from([id]))),
        }
    }

    fn own_events(&mut self) -> Vec<OwnEvent> {
        self.shell.own_events()
    }

    fn own(&self, tx_id: &B32) -> Option<OwnTx> {
        self.shell.own(tx_id)
    }

    fn add_relayed(&mut self, chain: &Engine<S, Peer>, now: Now, item: Vec<u8>) -> Result<Added, Refused> {
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, chain, now.slot, |at| shell.add_relayed(at, now.ms, &item))
            .unwrap_or_else(|| Err(Refused::new(Reject::new(PENDING_CAP))))
    }

    fn holds(&self, tx_id: &B32) -> bool {
        self.shell.holds_tx(tx_id)
    }

    fn own_all(&self) -> Vec<OwnTx> {
        self.shell.own_all()
    }
}

impl<S: Store + Send> TxPort<Engine<S, Peer>> for ShellPort {
    fn pool(&mut self) -> &mut dyn Pool<Engine<S, Peer>> {
        self
    }

    fn head(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, moved: &HeadMove) {
        let e = cx.chain;
        let now = cx.now;
        let joined: Vec<BlockItems> = moved.joined.iter().filter_map(|r| block_items(e, r)).collect();
        let left: Vec<BlockItems> = moved.left.iter().filter_map(|r| block_items(e, r)).collect();
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, e, now.slot, |at| shell.head(at, &joined, &left, now.ms));
        // Items that left: their PoP answers become fresh again.
        self.sigs.keep_only(&self.shell.held_auth_ids());
        self.publish(cx);
    }

    fn tick(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>) {
        let now = cx.now;
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, cx.chain, now.slot, |at| shell.tick(at, at.slot_ms(), now.ms));
        self.publish(cx);
    }

    fn double_proposals(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, found: Vec<DoubleProposal>) {
        let now = cx.now;
        let shell = &mut self.shell;
        with_at(&mut self.next, &self.sigs, cx.chain, now.slot, |at| {
            for d in found {
                // 8.5 kind 2: the two headers whole, the lower root first.
                let ev = Evidence::Proposals { a: d.first.encode(), b: d.second.encode() };
                if let Ok(item) = encode_fault_item(&ev) {
                    let _ = shell.add_own_fault(at, &item);
                }
            }
        });
        self.publish(cx);
    }

    fn lists(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, lists: Vec<(Peer, TxList)>) {
        let now = cx.now;
        let shell = &mut self.shell;
        let verdicts: Vec<(Option<u64>, Gossip)> = with_at(&mut self.next, &self.sigs, cx.chain, now.slot, |at| {
            lists
                .iter()
                .map(|(peer, l)| {
                    let v = shell.list_from(at, peer_key(peer), l.chosen, &l.bytes, now.ms, l.ticket.is_some());
                    (l.ticket, list_gossip(v))
                })
                .collect()
        })
        // Not judged now: no verdict but Ignore, so no peer pays for it.
        .unwrap_or_else(|| lists.iter().map(|(_, l)| (l.ticket, Gossip::Ignore)).collect());
        if let Some(net) = cx.net() {
            for (ticket, v) in verdicts {
                if let Some(t) = ticket {
                    net.verdict(t, v);
                }
            }
        }
        self.publish(cx);
    }
}

#[cfg(test)]
pub(crate) fn trial<S: Store, R>(e: &Engine<S, Peer>, slot: u64, f: impl FnOnce(&EngineAt<'_>) -> R) -> Option<R> {
    with_at(&mut None, &SigMemo::default(), e, slot, f)
}

#[cfg(test)]
mod passes_tests {
    use super::passes;

    /// A pick's item passes only when it runs and isn't refused: one whose
    /// run stops fails alone, and the pick goes on with the others.
    #[test]
    fn an_item_whose_run_stops_fails_alone() {
        assert!(passes::<(), ()>(Ok(Ok(()))));
        assert!(!passes::<(), ()>(Ok(Err(()))));
        assert!(!passes::<(), ()>(Err(chain_exec::ExecError::Input("a TDH day this node doesn't hold"))));
    }
}
