//! Read the accepted branch through one immutable view. A matching list
//! or grant is evidence of inclusion only. It cannot approve a key or act.
#[cfg(test)]
use super::draw_history::Policy;
use super::{decisions, draw_history, frozen_read};
#[cfg(test)]
use crate::consensus::RosterEntry;
use crate::{
    consensus::RosterStore,
    handlers::standing::follow::{retained::View, Checkpoint, History},
    typed::{self, Capability, ChampionRelease, ChampionTermKey, Principal, SessionKey},
};
use chain_state::{keys, records, State};
use chain_tx::{
    block::SignedBlockHeader,
    champion_keys::{self as ck, ChampionList},
    champion_lifecycle::ACT,
    envelope::{self, Admitted},
    hash::{list_root, Abi, B32, ZERO32},
    ids::{self, kind},
    ops::{CapabilityGrant, Op, GRANTEE_KEY},
    schedule::Schedule,
    schema::Value,
    TxHeader,
};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) mod attempts;
pub(crate) mod terms;
use crate::error::{ExecError, Fail};

/// This receipt has no raw public constructor. An authenticated list
/// can be rebuilt at restart from the same selected parent and result.
/// A negative decision is distinct from missing coverage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListDisposition {
    root: B32,
    ordinal: u16,
    txid: B32,
    code: u16,
    outs: Option<Vec<B32>>,
    cursor: Option<attempts::Cursor>,
}

impl ListDisposition {
    fn accepted(header: &SignedBlockHeader, ordinal: u16, txid: B32, outs: Option<Vec<B32>>) -> Self {
        Self { root: header.block_root(), ordinal, txid, code: 0, outs, cursor: None }
    }
    pub fn outs(&self) -> Option<&[B32]> {
        self.outs.as_deref()
    }
    pub fn ordinal(&self) -> u16 {
        self.ordinal
    }
    pub fn txid(&self) -> B32 {
        self.txid
    }
    pub fn root(&self) -> B32 {
        self.root
    }
    fn matches(&self, root: &B32, ordinal: u32, id: &B32, code: u16) -> bool {
        self.root == *root
            && self.txid == *id
            && u32::from(self.ordinal) == ordinal
            && self.code == code
            && (code == 0 || self.outs.is_none())
    }
}

/// The matched section and result inputs of a single accepted TXS item.
/// The transaction ID is always reconstructed from the admitted bytes.
pub struct Item<'a> {
    pub bytes: &'a [u8],
    pub list: Option<&'a ListDisposition>,
    pub code: u16,
    pub detail: u32,
    pub fee_paid: u128,
    pub ru_used: u64,
}

/// All transaction items in wire order, including failed transactions.
/// Non-TXS sections need only their checked section roots.
pub struct Frame<'a> {
    pub header: &'a SignedBlockHeader,
    pub sections: &'a [(u16, B32)],
    pub items: &'a [Item<'a>],
}

#[derive(Clone, Copy)]
struct Place {
    parent: B32,
    relay: B32,
    height: u64,
    slot: u64,
    time_ms: u64,
    transaction: u32,
}

pub(crate) struct Appointment {
    pub parent: B32,
    pub relay: B32,
    pub height: u64,
    pub slot: u64,
    pub transaction: u32,
    pub op_version: u16,
    pub wire_size: usize,
    pub body: Value,
    pub header: TxHeader,
}

pub(crate) struct Grant {
    pub height: u64,
    pub slot: u64,
    pub time_ms: u64,
    pub transaction: u32,
    pub relay: B32,
    pub not_before: u64,
    pub expires_at: u64,
}

/// Locations to read from an accepted branch. Never a certificate.
pub struct DrawRequest {
    pub champion: B32,
    pub anchor_height: u64,
    pub anchor_root: B32,
    pub draw_day: u32,
    pub draw_epoch: u64,
    pub release_ms: u64,
    pub term: u32,
}

pub struct Timeline<'a> {
    view: &'a View<'a>,
    parent: Checkpoint,
    at_ms: u64,
    inputs: std::collections::BTreeMap<B32, super::draw_history::IssuedPolicy>,
    state: &'a State,
    finalized: (u64, B32),
    first_slot: u64,
    list: Option<(ChampionList, draw_history::First, attempts::Cursor)>,
    rows: Arc<Rows>,
}

type Round = (B32, u32, u32, u8);
pub(crate) type ListAt<'a> = (u64, u64, u32, B32, &'a ChampionList);

#[derive(Default)]
struct Rows {
    lists: Vec<(Place, ChampionList)>,
    rounds: BTreeMap<Round, usize>,
    // Only a deciding first-list receipt can advance this index.
    cursors: BTreeMap<(B32, u32, u32), attempts::Cursor>,
    list_ids: BTreeMap<B32, u32>,
    out: BTreeMap<(B32, u32, B32), u32>,
    grants: Vec<(Place, TxHeader, CapabilityGrant)>,
    grant_ids: BTreeMap<(u64, B32), usize>,
    appointments: Vec<Appointment>,
}

impl Rows {
    fn record_list(&mut self, p: Place, body: ChampionList, outs: &[B32], cursor: attempts::Cursor) -> Option<()> {
        if !cursor.matches(&body, p.slot) {
            return None;
        }
        if outs.len() > ck::JOINT_SEATS
            || outs.windows(2).any(|w| w[0] >= w[1])
            || outs.first() == Some(&ZERO32)
            || (body.step != 1 && !outs.is_empty())
        {
            return None;
        }
        let n = self.list_ids.entry(p.relay).or_default();
        *n = n.checked_add(1)?;
        let key = (body.champion, body.term, body.attempt, body.step);
        // A later valid copy is still a paid relay. It never displaces
        // the first one or changes the term's cumulative exclusions.
        if let std::collections::btree_map::Entry::Vacant(e) = self.rounds.entry(key) {
            let at = (body.champion, body.term, body.attempt);
            match body.step {
                1 if self.cursors.insert(at, cursor).is_none() => {}
                2 if self.cursors.get(&at) == Some(&cursor) => {}
                _ => return None,
            }
            e.insert(self.lists.len());
            for &id in outs {
                self.out.entry((body.champion, body.term, id)).or_insert(body.attempt);
            }
            self.lists.push((p, body));
        }
        Some(())
    }
    fn first_round(&self, champion: &B32, term: u32, attempt: u32, step: u8) -> Option<ListAt<'_>> {
        let i = *self.rounds.get(&(*champion, term, attempt, step))?;
        let (p, list) = self.lists.get(i)?;
        Some((p.slot, p.height, p.transaction, p.relay, list))
    }
}

impl<'a> Timeline<'a> {
    /// A slice must include every accepted block from its first slot
    /// through finality. A skipped slot is not a skipped block. The frame
    /// checks the tip, schedule and state again before exposing this view.
    pub fn open(
        view: &'a View<'a>,
        parent: Checkpoint,
        state: &'a State,
        at_ms: u64,
        first_slot: u64,
        frames: &[Frame<'_>],
    ) -> Option<Self> {
        let schedule = view.accepted_schedule();
        if at_ms <= parent.time_ms
            || parent.root == ZERO32
            || parent.network == ZERO32
            || view.checkpoint(&parent.root, parent.height)? != parent
        {
            return None;
        }
        let finalized = final_point(view, parent, state, first_slot)?;
        if matches!(chain_tx::rules::joint_version(parent.rule_version), 19 | 20)
            && !schedule.entries().iter().any(|e| e.rule_version == 19 && e.activation_slot == first_slot)
        {
            return None;
        }
        if frames.is_empty() {
            // Before the first activation-era block finalizes, no new
            // assignment can be in this range. Require the authenticated
            // boundary itself. Never substitute emptiness for a gap.
            let boundary = schedule.entries().iter().find(|e| e.rule_version == 19)?;
            if boundary.activation_slot != first_slot || at_ms < boundary.activation_time_ms {
                return None;
            }
            let time = boundary.activation_time_ms.checked_sub(1)?.min(parent.time_ms);
            let last = view.checkpoint(&parent.root, view.height_at_or_before(&parent.root, time)?)?;
            if last.rule_version != 18 || last.time_ms > time {
                return None;
            }
            if last.height < parent.height {
                let next = view.checkpoint(&parent.root, last.height.checked_add(1)?)?;
                if next.time_ms < boundary.activation_time_ms {
                    return None;
                }
            }
            if finalized != (0, ZERO32) && finalized.0 > last.height {
                return None;
            }
            return Some(Self {
                view,
                state,
                parent,
                finalized,
                first_slot,
                at_ms,
                inputs: Default::default(),
                list: None,
                rows: Arc::default(),
            });
        }
        let first = frames.first()?.header;
        let last = frames.last()?.header;
        if first.slot < first_slot
            || last.height != finalized.0
            || last.block_root() != finalized.1
            || first.height.checked_add(u64::try_from(frames.len()).ok()?.checked_sub(1)?)? != last.height
        {
            return None;
        }
        let before = view.checkpoint(&parent.root, first.height.checked_sub(1)?)?;
        if before.time_ms >= schedule.slot_start_ms(first_slot)? {
            return None;
        }
        let mut out = Self {
            view,
            state,
            parent,
            finalized,
            first_slot,
            at_ms,
            inputs: Default::default(),
            list: None,
            rows: Arc::default(),
        };
        let mut prior = before;
        for frame in frames {
            let h = frame.header;
            let here = view.checkpoint(&parent.root, h.height)?;
            if h.try_encode().is_err()
                || h.network_id != parent.network
                || h.network_id != here.network
                || h.height != prior.height.checked_add(1)?
                || h.rule_version != here.rule_version
                || h.parent_root != prior.root
                || h.block_root() != here.root
                || schedule.slot_start_ms(h.slot)? != here.time_ms
                || here.time_ms <= prior.time_ms
            {
                return None;
            }
            out.append(frame, here.time_ms)?;
            prior = here;
        }
        Some(out)
    }

    pub fn bound(&self, root: &B32, height: u64, at_ms: u64, state: &State, schedule: &Schedule) -> bool {
        self.at_ms == at_ms
            && self.parent.root == *root
            && self.parent.height == height
            && std::ptr::eq(self.state, state)
            && std::ptr::eq(self.schedule(), schedule)
    }

    pub(crate) fn parent(&self) -> Checkpoint {
        self.parent
    }
    pub(crate) fn view(&self) -> &View<'a> {
        self.view
    }
    pub(crate) fn schedule(&self) -> &'a Schedule {
        self.view.accepted_schedule()
    }
    pub(crate) fn network(&self) -> B32 {
        self.parent.network
    }
    pub(crate) fn finalized(&self) -> (u64, B32) {
        self.finalized
    }
    pub(crate) fn first_slot(&self) -> u64 {
        self.first_slot
    }

    #[cfg(test)]
    pub(crate) fn lists(&self) -> impl Iterator<Item = (u64, u64, u32, B32, &ChampionList)> {
        self.rows.lists.iter().map(|(p, v)| (p.slot, p.height, p.transaction, p.relay, v))
    }

    #[cfg(test)]
    pub(crate) fn grants(&self) -> impl Iterator<Item = (u64, u64, u32, B32, &TxHeader, &CapabilityGrant)> {
        self.rows.grants.iter().map(|(p, h, g)| (p.slot, p.height, p.transaction, p.relay, h, g))
    }

    #[cfg(test)]
    pub(crate) fn appointment(&self, height: u64, index: u32) -> Option<&Appointment> {
        self.revision(height, index, 2)
    }

    pub(crate) fn flex_appointment(&self, height: u64, index: u32) -> Option<&Appointment> {
        self.revision(height, index, 3)
    }

    fn revision(&self, height: u64, index: u32, version: u16) -> Option<&Appointment> {
        let i = self.rows.appointments.binary_search_by_key(&(height, index), |v| (v.height, v.transaction)).ok()?;
        self.rows.appointments.get(i).filter(|a| a.op_version == version)
    }

    fn append(&mut self, frame: &Frame<'_>, time_ms: u64) -> Option<()> {
        let h = frame.header;
        let rules = self.schedule().rules_at(h.slot)?;
        if rules.network_id != h.network_id || rules.version != h.rule_version {
            return None;
        }
        let block = h.block_root();
        let mut leaves = Vec::new();
        let mut results = Vec::new();
        for (i, row) in frame.items.iter().enumerate() {
            let transaction = u32::from(u16::try_from(i).ok()?);
            let a = envelope::admit(row.bytes, rules).ok()?;
            if a.tx.network_id != h.network_id || a.tx_id == ZERO32 {
                return None;
            }
            leaves.push(a.tx.tx_leaf(&a.tx_id));
            results.push(
                Abi::tagged("6529.TxResult.v1")
                    .bytes32(&a.tx_id)
                    .uint(row.code.into())
                    .uint(row.detail.into())
                    .uint(row.fee_paid)
                    .uint(row.ru_used.into())
                    .hash(),
            );
            let at =
                Place { parent: h.parent_root, height: h.height, slot: h.slot, transaction, time_ms, relay: a.tx_id };
            if row.code == 0 && row.detail != 0 {
                return None;
            }
            if let Op::ChampionList(list) = a.op {
                if matches!(chain_tx::rules::joint_version(h.rule_version), 19 | 20) {
                    let fact = row.list?;
                    if !fact.matches(&block, transaction, &a.tx_id, row.code) || a.tx.op_version != 1 {
                        return None;
                    }
                    if let Some(outs) = fact.outs() {
                        Arc::get_mut(&mut self.rows)?.record_list(at, *list, outs, fact.cursor?)?;
                    }
                } else if row.list.is_some() {
                    return None;
                }
            } else if row.list.is_some() {
                return None;
            } else if row.code == 0 {
                self.success(at, a)?;
            }
        }
        check_roots(h, frame.sections, &leaves, &results)
    }

    fn success(&mut self, p: Place, a: Admitted) -> Option<()> {
        let rows = Arc::get_mut(&mut self.rows)?;
        let typed_version = a.op.version();
        match a.op {
            Op::CapabilityGrant(body) => {
                let key = (p.height, ids::object_id(&p.relay, 0, kind::CAPABILITY));
                if rows.grant_ids.insert(key, rows.grants.len()).is_some() {
                    return None;
                }
                rows.grants.push((p, a.tx.header, body));
            }
            _ if a.tx.op_type == chain_tx::champion_governance::RESHARE
                && matches!(a.tx.op_version, 2 | 3)
                && typed_version == a.tx.op_version =>
            {
                rows.appointments.push(Appointment {
                    parent: p.parent,
                    relay: p.relay,
                    height: p.height,
                    slot: p.slot,
                    transaction: p.transaction,
                    op_version: a.tx.op_version,
                    wire_size: a.size,
                    body: a.tx.body,
                    header: a.tx.header,
                });
            }
            _ => {}
        }
        Some(())
    }

    pub(crate) fn first_round(&self, champion: &B32, term: u32, attempt: u32, step: u8) -> Option<ListAt<'_>> {
        self.rows.first_round(champion, term, attempt, step)
    }

    pub(crate) fn excluded(&self, list: &ChampionList, key: &B32) -> bool {
        self.rows.out.get(&(list.champion, list.term, *key)).is_some_and(|n| *n < list.attempt)
    }

    pub(crate) fn list_draw(&self, list: &ChampionList) -> Option<&draw_history::First> {
        let (actual, draw, _) = self.list.as_ref()?;
        (list == actual && list.seat_table == draw.table && list.term == draw.term && list.champion == draw.champion)
            .then_some(draw)
    }

    pub(crate) fn attempt(&self, champion: &B32, term: u32, n: u32) -> Option<attempts::Attempt> {
        let (release, trigger) = draw_history::issuance::joint::start(self, champion, term)?;
        attempts::resolve(self, champion, term, n, release, trigger)
    }

    pub fn committee_draw(
        &self,
        rosters: &dyn RosterStore,
        champion: &B32,
        term: u32,
        n: u32,
    ) -> Result<draw_history::First, Fail> {
        let result = self.attempt(champion, term, n).ok_or_else(invalid).and_then(|a| {
            draw_history::issuance::joint::draw(self, rosters, champion, term, a.trigger_slot, None)
                .map(|value| value.draw().clone())
        });
        if self.proof_failure() {
            return Err(ExecError::Input("Champion draw proofs").into());
        }
        result
    }

    /// Only for a result included by the selected authenticated body.
    /// Neither a supplied byte flag nor a cache hit can create a receipt.
    pub fn replay_list(
        &self,
        rosters: &dyn RosterStore,
        header: &SignedBlockHeader,
        ordinal: u16,
        tx: &Admitted,
        code: u16,
        bls: &dyn crate::consensus::Bls,
    ) -> Result<ListDisposition, ExecError> {
        let Op::ChampionList(list) = &tx.op else {
            return Err(ExecError::Input("non-list replay"));
        };
        if !Self::needs_candidate(tx)
            || header.parent_root != self.parent.root
            || self.parent.height.checked_add(1) != Some(header.height)
            || self.network() != header.network_id
            || tx.tx.network_id != self.network()
            || tx.tx.header.rule_version != header.rule_version
            || self.schedule().slot_start_ms(header.slot) != Some(self.at_ms)
        {
            return Err(ExecError::Input("wrong list replay parent"));
        }
        // Admitted has public fields. Bind every projection to the body's
        // actual admitted transaction before issuing an archival outcome.
        let rules = self.schedule().rules_at(header.slot).ok_or(ExecError::Input("list replay rules"))?;
        let bytes = tx.tx.encode().map_err(|_| ExecError::Input("list replay bytes"))?;
        if envelope::admit(&bytes, rules).as_ref().ok() != Some(tx) {
            return Err(ExecError::Input("list replay projection"));
        }
        let mut cursor = None;
        let outs = if code == 0 {
            match self.for_candidate_checked(rosters, tx) {
                Ok(candidate) => {
                    let result = candidate.recheck_list(list, bls);
                    if result.is_some() {
                        cursor = Some(candidate.list.as_ref().ok_or(ExecError::Input("missing list draw"))?.2);
                    }
                    result
                }
                Err(Fail::Rule(_)) => None,
                Err(Fail::Stop(e)) => return Err(e),
            }
        } else {
            None
        };
        let mut receipt = ListDisposition::accepted(header, ordinal, tx.tx_id, outs);
        receipt.code = code;
        receipt.cursor = cursor;
        Ok(receipt)
    }

    pub(crate) fn unique_list(&self, tx: &B32) -> bool {
        self.rows.list_ids.get(tx) == Some(&1)
    }

    pub(crate) fn state(&self) -> &'a State {
        self.state
    }

    pub fn needs_candidate(item: &Admitted) -> bool {
        matches!(item.tx.header.joint_version(), 19 | 20)
            && matches!(
                (item.tx.op_type, item.tx.op_version),
                (chain_tx::champion_governance::RESHARE, 3) | (ACT, 3 | 4) | (0x1136, 1)
            )
    }

    fn incoming(tx: &envelope::SignedTx, op: &Op) -> Option<super::p61_flex::Statement> {
        if tx.op_type != chain_tx::champion_governance::RESHARE
            || tx.op_version != 3
            || op.code() != tx.op_type
            || op.version() != tx.op_version
        {
            return None;
        }
        let source = tx.body.as_struct()?.get(6)?.as_b32()?;
        let wire = decisions::flex_appointment_wire(&tx.body, &source).ok()?;
        let s = super::p61_flex::prefix(&wire).ok()?;
        (s.network == tx.network_id && s.rule == tx.header.rule_version && s.source().ok()? == source).then_some(s)
    }

    pub fn draw_request(item: &Admitted) -> Option<DrawRequest> {
        let s = Self::incoming(&item.tx, &item.op)?;
        Some(DrawRequest {
            champion: s.champion,
            anchor_height: s.anchor_height,
            anchor_root: s.anchor_root,
            draw_day: s.draw_day,
            draw_epoch: s.draw_epoch,
            release_ms: s.release_ms,
            term: s.term,
        })
    }

    /// Candidate-local proof selection. Only this item's incoming draw is
    /// new. Reopen earlier appointments from their accepted setup receipts.
    /// Never cache an input on the branch shared by another item.
    pub fn for_candidate_checked(
        &self,
        rosters: &dyn RosterStore,
        item: &Admitted,
    ) -> Result<Self, crate::error::Fail> {
        if !Self::needs_candidate(item) {
            return Err(invalid());
        }
        let candidate = self.select_candidate(rosters, &item.tx, &item.op);
        if self.proof_failure() {
            return Err(ExecError::Input("missing retained Champion proof").into());
        }
        candidate
    }

    pub fn proof_failure(&self) -> bool {
        self.view.proof_failure()
    }

    /// Resolve a proposal against the selected parent without issuing an
    /// admitted transaction or treating the proposal as a verified list.
    pub fn for_draft_checked(&self, rosters: &dyn RosterStore, draft: &envelope::MemberDraft) -> Result<Self, Fail> {
        let tx = draft.signed_tx();
        if !matches!(tx.header.joint_version(), 19 | 20)
            || !matches!((tx.op_type, tx.op_version), (chain_tx::champion_governance::RESHARE, 3) | (ACT, 3 | 4))
        {
            return Err(invalid());
        }
        let candidate = self.select_candidate(rosters, tx, draft.op());
        if self.proof_failure() {
            return Err(ExecError::Input("missing retained Champion proposal proof").into());
        }
        candidate
    }

    /// Resolve committee proofs before the outer wallet approves. Neither
    /// a wallet authorization nor an admitted transaction is issued here.
    pub fn for_wallet_checked(&self, rosters: &dyn RosterStore, draft: &envelope::WalletDraft) -> Result<Self, Fail> {
        let tx = draft.signed_tx();
        if !matches!(tx.header.joint_version(), 19 | 20)
            || !matches!((tx.op_type, tx.op_version), (chain_tx::champion_governance::RESHARE, 3) | (ACT, 4))
            || !tx.signatures.is_empty()
        {
            return Err(invalid());
        }
        let candidate = self.select_candidate(rosters, tx, draft.op());
        if self.proof_failure() {
            return Err(ExecError::Input("missing retained wallet preview proof").into());
        }
        candidate
    }

    fn select_candidate(&self, rosters: &dyn RosterStore, tx: &envelope::SignedTx, op: &Op) -> Result<Self, Fail> {
        if tx.network_id != self.network()
            || op.code() != tx.op_type
            || op.version() != tx.op_version
            || (self.finalized.0 == 0 && !matches!(op, Op::ChampionList(_)))
        {
            return Err(invalid());
        }
        let mut selected = Self {
            view: self.view,
            parent: self.parent,
            at_ms: self.at_ms,
            inputs: BTreeMap::new(),
            list: None,
            state: self.state,
            finalized: self.finalized,
            first_slot: self.first_slot,
            rows: Arc::clone(&self.rows),
        };
        if tx.op_type == ACT {
            return Ok(selected);
        }
        if let Op::ChampionList(list) = op {
            // Only the node's deciding-list check depends on this draw. A
            // nondeciding submission still goes through ordinary admission,
            // charging and the per-sender limit. Missing local evidence must
            // stop execution, including any failure reported by the view.
            let slot = self.schedule().slot_at_ms(self.at_ms).ok_or_else(invalid)?;
            if self.schedule().slot_start_ms(slot) != Some(self.at_ms) {
                return Err(invalid());
            }
            if self.finalized.0 == 0 {
                return Ok(selected);
            }
            let Some(attempt) = self.attempt(&list.champion, list.term, list.attempt) else {
                return Ok(selected);
            };
            if !attempt.accepts(list.step, list.turn, slot)
                || (list.mark == 1 && !attempt.short_allowed(list.turn))
                || (list.step == 2 && attempt.first.is_none())
            {
                return Ok(selected);
            }
            let issue = match draw_history::issuance::joint::draw(
                self,
                rosters,
                &list.champion,
                list.term,
                attempt.trigger_slot,
                None,
            ) {
                Ok(issued) => issued,
                Err(Fail::Rule(_)) => return Ok(selected),
                Err(stop @ Fail::Stop(_)) => return Err(stop),
            };
            let draw = issue.draw();
            if draw.table != list.seat_table {
                return Ok(selected);
            }
            selected.list = Some((list.as_ref().clone(), draw.clone(), attempt.cursor()));
            return Ok(selected);
        }
        let s = Self::incoming(tx, op).ok_or_else(invalid)?;
        let source = s.source().map_err(|_| invalid())?;
        // A 1112 request with no deciding pair cannot authorize a key.
        // Never replay earlier attempts on account of a guessed number.
        if !self.rows.rounds.contains_key(&(s.champion, s.term, s.attempt, 2)) {
            return Err(invalid());
        }
        let attempt = self.attempt(&s.champion, s.term, s.attempt).ok_or_else(invalid)?;
        if attempt.first != Some(s.first_id)
            || attempt.second != Some(s.second_id)
            || attempt.trigger_slot != s.trigger_slot
            || attempt.floor != s.floor
        {
            return Err(invalid());
        }
        let data =
            draw_history::issuance::joint::draw(self, rosters, &s.champion, s.term, attempt.trigger_slot, Some(&s))?;
        selected.attach_inputs(source, data).ok_or_else(invalid)
    }

    /// Never overwrite a previously selected policy or roster. Only
    /// draw_history may issue the independently selected policy.
    pub(crate) fn attach_inputs(mut self, source: B32, data: super::draw_history::IssuedPolicy) -> Option<Self> {
        if source == ZERO32 || self.inputs.contains_key(&source) || !data.matches(self.parent, &source) {
            return None;
        }
        self.inputs.insert(source, data);
        Some(self)
    }

    pub(crate) fn issued(&self, source: &B32) -> Option<&draw_history::IssuedPolicy> {
        self.inputs.get(source).filter(|d| d.matches(self.parent, source))
    }

    #[cfg(test)]
    pub(crate) fn draw_inputs(&self, source: &B32) -> Option<(Policy, u64, &[RosterEntry])> {
        let data = self.inputs.get(source)?;
        if !data.matches(self.parent, source) {
            return None;
        }
        Some((data.policy(), data.witness_height(), data.entries()))
    }

    /// A matching transaction must have succeeded at the recorded
    /// height. The active parent rows must agree with the exact grant.
    pub(crate) fn grant(
        &self,
        champion: &B32,
        term: u32,
        grant_id: &B32,
        key_id: &B32,
        group_key: &B32,
    ) -> Option<Grant> {
        let now = self.at_ms;
        let s = self.state;
        if *champion == ZERO32
            || *grant_id == ZERO32
            || *key_id == ZERO32
            || *group_key == ZERO32
            || ids::key_id(2, group_key) != *key_id
            || frozen_read(s, champion, now).ok()?
        {
            return None;
        }
        let principal = typed::get::<Principal, _>(s, &keys::principal(champion)).ok()?;
        let release = keys::champion_release(champion);
        if !principal.is_champion() || principal.status != Principal::ACTIVE || !records::exists(s, &release).ok()? {
            return None;
        }
        let start = typed::get::<ChampionRelease, _>(s, &release).ok()?.time_ms;
        let tk = typed::get::<ChampionTermKey, _>(s, &keys::champion_term_key(champion, term)).ok()?;
        let g = typed::get::<Capability, _>(s, &keys::capability(grant_id)).ok()?;
        let k = typed::get::<SessionKey, _>(s, &keys::session_key(champion, key_id)).ok()?;
        if ck::term_of(start, now)? != term
            || ck::term_of(start, g.not_before)? != term
            || !ck::in_reach(start, tk.time_ms, term)
            || tk.time_ms > now
            || tk.key_id != *key_id
            || tk.grant_id != *grant_id
            || g.grantor != *champion
            || g.grantee != *key_id
            || g.grantee_kind != GRANTEE_KEY
            || g.ops != [ACT]
            || !g.live_at(now)
            || k.status != SessionKey::ACTIVE
            || k.key_type != 2
            || k.grant_id != *grant_id
            || k.public_key.as_slice() != group_key.as_slice()
            || k.added_height != g.created_height
            || k.revoked_height != 0
        {
            return None;
        }
        let index = self.rows.grant_ids.get(&(g.created_height, *grant_id))?;
        let (p, header, body) = self.rows.grants.get(*index)?;
        let effective = if body.not_before == 0 { p.time_ms } else { body.not_before };
        if p.time_ms != tk.time_ms
            || header.principal != *champion
            || body.grantee_kind != GRANTEE_KEY
            || body.grantee != *key_id
            || body.grantee_key_type != 2
            || body.grantee_public_key != k.public_key
            || body.ops != [ACT]
            || body.expires_at != g.expires_at
            || effective != g.not_before
            || body.accept_mode != g.accept_mode
            || body.flags != g.flags
        {
            return None;
        }
        Some(Grant {
            height: p.height,
            time_ms: p.time_ms,
            slot: p.slot,
            transaction: p.transaction,
            relay: p.relay,
            not_before: effective,
            expires_at: g.expires_at,
        })
    }
}

fn invalid() -> Fail {
    Fail::field(chain_tx::codes::NOT_RELEASED, 0)
}

/// Compare the two committed lists at identical ordinals. Supplying
/// just the successful subset cannot reproduce either root.
fn check_roots(header: &SignedBlockHeader, sections: &[(u16, B32)], leaves: &[B32], results: &[B32]) -> Option<()> {
    const TXS: u16 = 6;
    if leaves.len() != results.len() || list_root("6529.TxResults.v1", results) != header.results_root {
        return None;
    }
    let mut seen = false;
    let mut words = Vec::new();
    for &(id, root) in sections {
        if id == TXS {
            if seen || root != list_root("6529.BodySection.v1", leaves) {
                return None;
            }
            seen = true;
        }
        words.push(Abi::tagged("6529.BodySectionLeaf.v1").uint(id.into()).bytes32(&root).hash());
    }
    if (!seen && !leaves.is_empty()) || list_root("6529.BodyRoot.v1", &words) != header.body_root {
        return None;
    }
    Some(())
}

/// Finality is read from the selected parent's state. The finalized
/// checkpoint may precede the epoch boundary when its slot was skipped.
fn final_point(view: &View<'_>, parent: Checkpoint, state: &State, first_slot: u64) -> Option<(u64, B32)> {
    use crate::consensus::ffg::Finality;
    // The parent in the block runner must also match the provable
    // post-state of the selected tip, not just an advertised block ID.
    let row = view.proof(&parent, &keys::finality())?;
    let f = &row.fields;
    if f.height != parent.height
        || f.network_id != parent.network
        || f.native_time != parent.time_ms
        || f.rule_version != parent.rule_version
        || state.roots() != (f.app_state_root, f.registration_root)
        || row.proof.state_key != keys::finality()
        || row.proof.value.is_none()
    {
        return None;
    }
    row.verify(&parent.root).ok()?;
    let f = typed::get::<Finality, _>(state, &keys::finality()).ok()?.finalized;
    let schedule = view.accepted_schedule();
    let t = schedule.slot_start_ms(schedule.epoch_first_slot(f.epoch)?)?;
    if f.root == ZERO32 || t > parent.time_ms {
        return None;
    }
    // The last .18 parent may be the first retained point after upgrade.
    // A proved finality horizon strictly before .19 cannot authorize any
    // history item. Do not invent a height or claim the boundary finalized.
    if schedule
        .entries()
        .iter()
        .any(|e| e.rule_version == 19 && e.activation_slot == first_slot && t < e.activation_time_ms)
    {
        return Some((0, ZERO32));
    }
    let height = view.height_at_or_before(&parent.root, t)?;
    let last = view.checkpoint(&parent.root, height)?;
    if f.root == ZERO32
        || height == 0
        || height > parent.height
        || last.root != f.root
        || last.network != parent.network
        || last.time_ms > t
    {
        return None;
    }
    Some((height, f.root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_body_and_result_order() {
        let txs = [[1; 32], [2; 32]];
        let results = [[3; 32], [4; 32]];
        let tx_root = list_root("6529.BodySection.v1", &txs);
        let sections = [(5u16, [9; 32]), (6, tx_root)];
        let body = [
            Abi::tagged("6529.BodySectionLeaf.v1").uint(5).bytes32(&[9; 32]).hash(),
            Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&tx_root).hash(),
        ];
        let h = SignedBlockHeader {
            network_id: [1; 32],
            rule_version: 19,
            height: 2,
            slot: 2,
            parent_root: [7; 32],
            proposer_key_id: [6; 32],
            randao_reveal: [0; 96],
            state_commitment: [5; 32],
            body_root: list_root("6529.BodyRoot.v1", &body),
            results_root: list_root("6529.TxResults.v1", &results),
            body_bytes: 0,
            body_encoding: 1,
            resources: Vec::new(),
            signature: [0; 96],
        };
        check_roots(&h, &sections, &txs, &results).unwrap();
        assert!(check_roots(&h, &sections, &[txs[1], txs[0]], &results).is_none());
        assert!(check_roots(&h, &sections, &txs, &[results[1], results[0]]).is_none());
        assert!(check_roots(&h, &sections, &txs[..1], &results[..1]).is_none());
        assert!(check_roots(&h, &sections, &txs, &results[..1]).is_none());
        assert!(check_roots(&h, &sections[..1], &txs, &results).is_none());
        assert!(check_roots(&h, &[sections[1], sections[1]], &txs, &results).is_none());
    }
}

// Exercise branch selection and the actual validator state-proof codec.
// The synthetic header chain here does not model consensus signatures.
#[cfg(test)]
mod branch_tests {
    use super::*;
    use crate::consensus::ffg::{ChainCheckpoint, Finality};
    use crate::handlers::standing::follow::retained::Archive;
    use chain_state::StateCommitment;
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1 as NET,
        schedule::{decode_schedule_file, schedule_root},
    };

    fn step(
        schedule: &Schedule,
        state: &State,
        slot: u64,
        height: u64,
        prior: B32,
    ) -> (SignedBlockHeader, StateCommitment) {
        let (app_state_root, registration_root) = state.roots();
        let version = schedule.rules_at(slot).unwrap().version;
        let fields = StateCommitment {
            network_id: NET,
            rule_version: version,
            height,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            roster_root: [8; 32],
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..Default::default()
        };
        let header = SignedBlockHeader {
            network_id: NET,
            rule_version: version,
            height,
            slot,
            parent_root: prior,
            proposer_key_id: [1; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: list_root("6529.BodyRoot.v1", &[]),
            results_root: list_root("6529.TxResults.v1", &[]),
            body_bytes: 0,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        (header, fields)
    }

    fn list_candidate(t: &Timeline<'_>, slot: u64) -> Admitted {
        use chain_tx::testing::Wallet;
        let sender = Wallet::from_seed(b"list before first finality");
        let rules = t.schedule().rules_at(slot).unwrap();
        let op = Op::ChampionList(Box::new(ChampionList {
            champion: [21; 32],
            seat_table: [22; 32],
            digest: [23; 32],
            step: 1,
            sender_day: t.schedule().cycle_day(slot).unwrap().try_into().unwrap(),
            seats: vec![255; 4],
            out: vec![0; 4],
            endorsers: vec![255; 4],
            signature: vec![7; 96],
            ..Default::default()
        }));
        let mut tx = envelope::SignedTx {
            network_id: t.network(),
            header: TxHeader {
                principal: [25; 32],
                key_type: 1,
                key_id: sender.key_id(),
                rule_version: rules.version,
                fee_mode: 3,
                not_before: t.at_ms,
                expires_at: t.at_ms + 120_000,
                max_fee: 20_000_000_000_000_000_000,
                max_work: rules.max_tx_work,
                ..Default::default()
            },
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        tx.signatures.push(sender.entry(&tx.tx_id().unwrap()));
        let bytes = tx.encode().unwrap();
        envelope::admit(&bytes, rules).unwrap()
    }

    // A list can consume the normal per-sender submission quota before its
    // term is eligible. Its lack of a deciding draw is a negative outcome.
    fn unconfirmed_list(t: &Timeline<'_>, slot: u64) {
        use crate::consensus::fixture::{Marked, Store};
        let item = list_candidate(t, slot);
        let store = Store::default();
        let chosen = t.for_candidate_checked(&store, &item).unwrap();
        let Op::ChampionList(list) = &item.op else { unreachable!() };
        assert!(chosen.list_draw(list).is_none());
        assert!(chosen.recheck_list(list, &Marked).is_none());
        let (header, _) = step(t.schedule(), t.state(), slot, t.parent().height + 1, t.parent().root);
        for code in [0, 1] {
            let result = t.replay_list(&store, &header, 0, &item, code, &Marked).unwrap();
            assert!(result.outs().is_none());
            assert!(result.matches(&header.block_root(), 0, &item.tx_id, code));
            assert!(!result.matches(&header.block_root(), 1, &item.tx_id, code));
            assert!(!result.matches(&header.block_root(), 0, &item.tx_id, code ^ 1));
            assert!(!result.matches(&t.parent().root, 0, &item.tx_id, code));
        }
        let mut altered = item;
        altered.tx_id[0] ^= 1;
        assert!(t.replay_list(&store, &header, 0, &altered, 0, &Marked).is_err());
    }

    #[test]
    fn a_missing_release_proof_stops_list_replay_instead_of_recording_a_negative_result() {
        use crate::consensus::fixture::{Marked, Store};
        use crate::handlers::standing::follow::retained::HistoricalProof;
        struct Missing;
        impl HistoricalProof for Missing {
            fn proof_at(&self, _: &Checkpoint, _: &[u8]) -> Option<chain_state::StateProof> {
                None
            }
        }
        let entries = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
        let Some(first) = entries.iter().find(|row| row.rule_version == 19).map(|row| row.activation_slot) else {
            assert!(entries.iter().all(|entry| entry.rule_version < 19));
            return;
        };
        let schedule = Schedule::new(entries, NET);
        let mut archive = Archive::new(&schedule).unwrap();
        let mut state = State::new();
        let (prior, before) = step(&schedule, &state, first - 1, 300, [3; 32]);
        let last = archive.append(&prior, &before).unwrap();
        let key = keys::champion_release(&[21; 32]);
        let release = ChampionRelease { slot: first, time_ms: schedule.slot_start_ms(first).unwrap() };
        typed::put(&mut state, &key, &release).unwrap();
        let (at, original) = step(&schedule, &state, first, 301, last.root);
        let anchor = archive.append(&at, &original).unwrap();
        let witness = Archive::witness(&at, &original, &state, &key).unwrap();
        let epoch = schedule.epoch(first).unwrap();
        let finality = Finality { finalized: ChainCheckpoint { epoch, root: anchor.root }, ..Default::default() };
        typed::put(&mut state, &keys::finality(), &finality).unwrap();
        let slot = schedule.epoch_first_slot(epoch + 2).unwrap();
        let (head, fields) = step(&schedule, &state, slot, 302, anchor.root);
        let parent = archive.append(&head, &fields).unwrap();
        archive.retain(Archive::witness(&head, &fields, &state, &keys::finality()).unwrap()).unwrap();
        let frames = [Frame { header: &at, sections: &[], items: &[] }];
        let now = schedule.slot_start_ms(slot + 1).unwrap();
        {
            let view = archive.view(parent).unwrap().with_proofs(&Missing);
            let t = Timeline::open(&view, parent, &state, now, first, &frames).unwrap();
            let item = list_candidate(&t, slot + 1);
            let store = Store::default();
            assert!(matches!(t.for_candidate_checked(&store, &item), Err(Fail::Stop(_))));
            assert!(t.proof_failure());
            let (next, _) = step(&schedule, &state, slot + 1, 303, parent.root);
            assert!(t.replay_list(&store, &next, 0, &item, 0, &Marked).is_err());
        }
        archive.retain(witness).unwrap();
        let view = archive.view(parent).unwrap().with_proofs(&Missing);
        let t = Timeline::open(&view, parent, &state, now, first, &frames).unwrap();
        unconfirmed_list(&t, slot + 1);
        assert!(!t.proof_failure());
    }

    #[test]
    fn only_proved_finality_before_activation_can_have_empty_history() {
        let entries = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
        let Some(boundary) = entries.iter().find(|e| e.rule_version == 19) else {
            assert!(entries.iter().all(|e| e.rule_version < 19));
            return;
        };
        let first = boundary.activation_slot;
        let schedule = Schedule::new(entries, NET);
        let old_epoch = schedule.epoch(first).unwrap() - 2;
        let mut state = State::new();
        let finality =
            Finality { finalized: ChainCheckpoint { epoch: old_epoch, root: [90; 32] }, ..Default::default() };
        typed::put(&mut state, &keys::finality(), &finality).unwrap();
        let mut archive = Archive::new(&schedule).unwrap();
        let (h, f) = step(&schedule, &state, first - 3, 200, [44; 32]);
        let before = archive.append(&h, &f).unwrap();
        let now = schedule.slot_start_ms(first).unwrap();
        {
            let view = archive.view(before).unwrap();
            assert!(Timeline::open(&view, before, &state, now, first, &[]).is_none());
        }
        archive.retain(Archive::witness(&h, &f, &state, &keys::finality()).unwrap()).unwrap();
        {
            let view = archive.view(before).unwrap();
            let timeline = Timeline::open(&view, before, &state, now, first, &[]).unwrap();
            assert_eq!(timeline.finalized(), (0, ZERO32));
            assert!(timeline.grants().next().is_none() && timeline.lists().next().is_none());
            assert!(Timeline::open(&view, before, &state, now, first + 1, &[]).is_none());
            assert!(Timeline::open(&view, before, &state, now - 1, first, &[]).is_none());
        }
        let (h1, f1) = step(&schedule, &state, first + 1, 201, before.root);
        let head = archive.append(&h1, &f1).unwrap();
        archive.retain(Archive::witness(&h1, &f1, &state, &keys::finality()).unwrap()).unwrap();
        let then = schedule.slot_start_ms(first + 2).unwrap();
        let view = archive.view(head).unwrap();
        let timeline = Timeline::open(&view, head, &state, then, first, &[]).unwrap();
        assert_eq!(timeline.finalized(), (0, ZERO32));
        unconfirmed_list(&timeline, first + 2);
        assert!(Timeline::open(&view, head, &state, then, first, &[Frame { header: &h1, sections: &[], items: &[] }])
            .is_none());
    }

    fn rostered_sender(s: &mut State, schedule: &Schedule, slot: u64) -> crate::consensus::fixture::Day {
        use crate::{consensus::roster, money, numbers};
        let sender = chain_tx::testing::Wallet::from_seed(b"list before first finality");
        let payer = [25; 32];
        let key = sender.address();
        let who = Principal { kind: 1, status: 1, wallets: 1, anchor: key, created_height: 1, ..Principal::default() };
        typed::put(s, &keys::principal(&payer), &who).unwrap();
        typed::put(s, &keys::bound_at(&payer, 0), &typed::BoundAt { address: key }).unwrap();
        typed::put(
            s,
            &keys::address_binding(&key),
            &typed::AddressBinding { principal_id: payer, via: 1, ..Default::default() },
        )
        .unwrap();
        numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &payer, 1).unwrap();
        crate::champions::prove(s, &key).unwrap();
        let rules = schedule.rules_at(slot).unwrap();
        typed::put(
            s,
            &keys::identity_import(),
            &typed::IdentityImport {
                file_hash: rules.import_file_hash,
                count: 1,
                next: 1,
                start_ms: 0,
                done_height: 2,
            },
        )
        .unwrap();
        let asset = rules.currency_asset;
        money::credit(s, keys::HolderKind::Principal, &payer, &asset, 100_000_000_000_000_000_000).unwrap();
        let day = schedule.cycle_day(slot).unwrap().try_into().unwrap();
        let pubkey = blst::min_pk::SecretKey::key_gen(&[42; 32], &[]).unwrap().sk_to_pk().compress();
        let entry = RosterEntry {
            account: sender.key_id(),
            pubkey,
            key_id: chain_tx::consensus::validator_key_id(&pubkey),
            weight: 10,
            first: false,
            active: true,
        };
        let (top, w) = roster::sum_top(&[roster::leaf(&entry)]).unwrap();
        let rec = typed::Roster {
            roster_root: roster::root(day, 1, &top, w, w, 0),
            top,
            keys: 1,
            accounts: 1,
            w,
            x: w,
            f: 0,
            flags: 0,
        };
        roster::verify_list(day, &rec, &[entry]).unwrap();
        typed::put(s, &keys::roster(day), &rec).unwrap();
        crate::consensus::fixture::Day(vec![entry])
    }

    // At the start of a term no draw can decide. The roster sender can
    // still pay for exactly one ordinary submission in the list window.
    fn charged_list(t: &Timeline<'_>, slot: u64, roster: &crate::consensus::fixture::Day) {
        use crate::consensus::fixture::Store;
        use crate::{fees, money, params, tdh::HeldLists, tx, Block, EntryOrdinal, Env, TxOutcome};
        let rates = t.schedule().rules_at(slot).unwrap();
        let params = params::Params {
            epochs: params::EpochClock::of(t.schedule()).unwrap(),
            ..params::Params::new(rates.clone())
        };
        let prices = fees::FeeRules::new(
            rates
                .fee_resources
                .iter()
                .map(|(id, r)| {
                    (
                        *id,
                        chain_econ::fees::FeeResource {
                            kind: r.kind,
                            section_id: r.section_id,
                            target_per_slot: r.target_per_slot,
                            max_per_block: r.max_per_block,
                            min_base_fee: r.min_base_fee,
                            change_denominator: r.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .unwrap();
        let mut fees = fees::BlockFees {
            fee_rules: &prices,
            base_fees: fees::base_fees_of(t.state(), &prices).unwrap(),
            ru_so_far: 0,
            proposer: (roster.0[0].account, roster.0[0].key_id),
        };
        let parent = (t.state(), t.parent().root, t.parent().height);
        let block = Block { height: t.parent().height + 1, time_ms: t.at_ms };
        let env = Env { params: &params, block, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
        let mut state = t.state().fork();
        let key = keys::champion_list_last(&[21; 32]);
        let store = Store::default();
        let sender = chain_tx::testing::Wallet::from_seed(b"list before first finality");
        let mut msg = list_candidate(t, slot).tx;
        for (index, code) in [0, chain_tx::codes::LIST_SENT].into_iter().enumerate() {
            msg.header.nonce = index as u64;
            msg.signatures.clear();
            msg.signatures.push(sender.entry(&msg.tx_id().unwrap()));
            let bytes = msg.encode().unwrap();
            let (item, signers, listed) =
                tx::admit_listed(&state, &bytes, rates, &block, &chain_tx::sig::Native).unwrap();
            let chosen = t.for_candidate_checked(&store, &item).unwrap();
            let fee = fees::FeeStep::new(&fees, signers.fee_allowance, rates)
                .at_champion_item(parent, &block, index as u16, &item, &crate::consensus::NoBls)
                .with_champion_history(&chosen, t.schedule())
                .unwrap();
            let balance =
                |s: &State| money::balance(s, keys::HolderKind::Principal, &[25; 32], &rates.currency_asset).unwrap();
            let before = balance(&state);
            let result =
                tx::execute_charged_in(&state, &env, roster, &item, &signers.cosigners, &listed, &fee).unwrap();
            let TxOutcome::Executed(done) = result else { panic!("{result:?}") };
            assert_eq!(
                (done.code, done.detail),
                (code, if index == 0 { 0 } else { chain_tx::codes::Reject::field(code, 10, 0).detail })
            );
            assert!(fee.verified_list().is_none());
            assert_eq!(done.diff.contains_key(&key), index == 0);
            let charged = done.fee.unwrap().charge;
            assert!(charged > 0);
            state.apply(&done.diff).unwrap();
            assert_eq!(before - balance(&state), charged);
            let current = typed::get::<typed::ChampionListLast, _>(&state, &key).unwrap();
            assert_eq!(current.sent, vec![1]);
            assert_eq!(current.window, ck::list_window(slot));
            assert_eq!(Some(current.day), block.cycle_day());
            let (header, _) = step(t.schedule(), &state, slot, block.height, t.parent().root);
            let replay = t.replay_list(&store, &header, index as u16, &item, code, &crate::consensus::NoBls).unwrap();
            assert_eq!(replay.outs(), None);
            assert_eq!(replay.code, code);
            fees.ru_so_far += done.ru_used;
        }
        assert!(!records::exists(t.state(), &key).unwrap());
    }

    #[test]
    fn too_early_to_decide_still_charges_and_consumes_the_sender_bit() {
        let entries = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
        let Some(first) = entries.iter().find(|row| row.rule_version == 19).map(|row| row.activation_slot) else {
            assert!(entries.iter().all(|entry| entry.rule_version < 19));
            return;
        };
        let schedule = Schedule::new(entries, NET);
        let mut state = State::new();
        let mut archive = Archive::new(&schedule).unwrap();
        let finality = Finality {
            finalized: ChainCheckpoint { epoch: schedule.epoch(first).unwrap() - 2, root: [90; 32] },
            ..Default::default()
        };
        typed::put(&mut state, &keys::finality(), &finality).unwrap();
        let (prior, before) = step(&schedule, &state, first - 1, 300, [3; 32]);
        let last = archive.append(&prior, &before).unwrap();
        let roster = rostered_sender(&mut state, &schedule, first + 1);
        let champion = typed::Champion { founder: [27; 32], charter_hash: [28; 32], ..Default::default() };
        typed::put(&mut state, &keys::champion(&[21; 32]), &champion).unwrap();
        let release = ChampionRelease { slot: first, time_ms: schedule.slot_start_ms(first).unwrap() };
        typed::put(&mut state, &keys::champion_release(&[21; 32]), &release).unwrap();
        let (at, fields) = step(&schedule, &state, first, 301, last.root);
        let parent = archive.append(&at, &fields).unwrap();
        archive.retain(Archive::witness(&at, &fields, &state, &keys::finality()).unwrap()).unwrap();
        let view = archive.view(parent).unwrap();
        let now = schedule.slot_start_ms(first + 1).unwrap();
        let timeline = Timeline::open(&view, parent, &state, now, first, &[]).unwrap();
        assert_eq!(timeline.finalized(), (0, ZERO32));
        charged_list(&timeline, first + 1, &roster);
    }

    #[test]
    fn selected_tip_state_finality_and_complete_range() {
        let mut entries = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
        entries.retain(|e| e.rule_version <= 18);
        let schedule = Schedule::new(entries, NET);
        let epoch = schedule.epoch(schedule.entries().last().unwrap().activation_slot).unwrap() + 2;
        let end = schedule.epoch_first_slot(epoch).unwrap();
        let mut archive = Archive::new(&schedule).unwrap();
        let empty = State::new();
        let (h, f) = step(&schedule, &empty, end - 4, 100, [7; 32]);
        let first = archive.append(&h, &f).unwrap();
        let (h1, f1) = step(&schedule, &empty, end - 3, 101, first.root);
        let one = archive.append(&h1, &f1).unwrap();
        // One skipped slot before the checkpoint.
        let (h2, f2) = step(&schedule, &empty, end - 1, 102, one.root);
        let two = archive.append(&h2, &f2).unwrap();
        let mut state = State::new();
        let marker = Finality { finalized: ChainCheckpoint { epoch, root: two.root }, ..Default::default() };
        typed::put(&mut state, &keys::finality(), &marker).unwrap();
        let (h3, f3) = step(&schedule, &state, end + 16, 103, two.root);
        let parent = archive.append(&h3, &f3).unwrap();
        let now = schedule.slot_start_ms(end + 17).unwrap();
        let frames =
            [Frame { header: &h1, sections: &[], items: &[] }, Frame { header: &h2, sections: &[], items: &[] }];
        {
            let v = archive.view(parent).unwrap();
            assert!(Timeline::open(&v, parent, &state, now, end - 3, &frames).is_none());
        }
        archive.retain(Archive::witness(&h3, &f3, &state, &keys::finality()).unwrap()).unwrap();
        let v = archive.view(parent).unwrap();
        let t = Timeline::open(&v, parent, &state, now, end - 3, &frames).unwrap();
        assert_eq!(t.finalized(), (102, two.root));
        assert!(t.bound(&parent.root, 103, now, &state, &schedule));
        assert!(!t.bound(&parent.root, 103, now + 1, &state, &schedule));
        assert!(!t.bound(&two.root, 103, now, &state, &schedule));
        assert!(!t.bound(&parent.root, 103, now, &empty, &schedule));
        assert!(t.lists().next().is_none() && t.grants().next().is_none());
        super::super::term_trace::assert_missing_grant(&t);
        assert!(t.flex_appointment(101, 0).is_none());
        assert!(t.appointment(101, 0).is_none() && t.draw_inputs(&[1; 32]).is_none());
        assert!(Timeline::open(&v, parent, &state, now, end - 3, &frames[1..]).is_none());
        assert!(Timeline::open(&v, parent, &state, now, end - 3, &frames[..1]).is_none());
        assert!(Timeline::open(&v, two, &state, now, end - 3, &frames).is_none());
        assert!(Timeline::open(&v, parent, &empty, now, end - 3, &frames).is_none());
        let mut fork = h1.clone();
        fork.proposer_key_id = [99; 32];
        let altered =
            [Frame { header: &fork, sections: &[], items: &[] }, Frame { header: &h2, sections: &[], items: &[] }];
        assert!(Timeline::open(&v, parent, &state, now, end - 3, &altered).is_none());
    }
}
