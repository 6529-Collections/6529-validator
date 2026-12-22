//! The historical part of a payment journal. The only starting point is
//! the authenticated last pre-joint state. All later samples are from the
//! checked successor state, including a withdrawal in the installing block.
//! There is no decoder or constructor for caller-supplied term evidence.
use super::{
    decisions::{self, Committee},
    frozen_read, Timeline,
};
use crate::{
    error::{ExecError, Fail},
    typed::{self, Capability, ChampionRelease, ChampionTermKey, Principal, SessionKey},
};
use chain_state::{keys, records::AccessError, Prepared, State, StateCommitment, StateScan, StateView};
use chain_tx::{
    block::SignedBlockHeader,
    champion_keys::{term_start, CHAMPION_TERM_MS},
    codes,
    hash::{Abi, B32, ZERO32},
};
use std::{collections::BTreeMap, sync::Arc};

#[cfg(test)]
mod tests;

type Revision = (B32, u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TermAnchor {
    pub height: u64,
    pub time: u64,
    pub block: B32,
    pub roots: (B32, B32),
}

#[derive(Clone, Debug)]
pub(crate) struct TermProof {
    receipt: Committee,
    key: ChampionTermKey,
    grant: Capability,
    installed: TermAnchor,
    revoked: Option<TermAnchor>,
    end: Option<TermAnchor>,
    veto: Option<u16>,
    prefix: B32,
}
impl TermProof {
    pub(crate) fn receipt(&self) -> &Committee {
        &self.receipt
    }
    pub(crate) fn key(&self) -> &ChampionTermKey {
        &self.key
    }
    pub(crate) fn grant(&self) -> &Capability {
        &self.grant
    }
    pub(crate) fn installed(&self) -> TermAnchor {
        self.installed
    }
    pub(crate) fn revoked(&self) -> Option<TermAnchor> {
        self.revoked
    }
    pub(crate) fn end(&self) -> Option<TermAnchor> {
        self.end
    }
    pub(crate) fn veto(&self) -> Option<u16> {
        self.veto
    }
}

#[derive(Clone, Debug, Default)]
struct Book {
    rows: BTreeMap<Revision, TermProof>,
    last: BTreeMap<B32, u32>,
    grants: BTreeMap<B32, Revision>,
    due: BTreeMap<(u64, Revision), ()>,
    completed: BTreeMap<B32, u32>,
    eligible: BTreeMap<Revision, ()>,
    invalid: BTreeMap<Revision, Fail>,
}

/// An off-state projection. It conveys no authority until the reader
/// compares its exact parent root with a separately authenticated view.
#[derive(Clone, Debug)]
pub struct TermIndex {
    tip: Option<TermAnchor>,
    network: B32,
    book: Arc<Book>,
}

fn bad() -> ExecError {
    ExecError::Invariant("unverified committee receipt history")
}
fn require(ok: bool) -> Result<(), ExecError> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn bind(h: &SignedBlockHeader, f: &StateCommitment, s: &State) -> Result<TermAnchor, ExecError> {
    require(
        !s.is_witness()
            && h.state_commitment == f.hash()
            && h.network_id == f.network_id
            && h.height == f.height
            && h.rule_version == f.rule_version
            && s.roots() == (f.app_state_root, f.registration_root)
            && h.try_encode().is_ok(),
    )?;
    Ok(TermAnchor { height: h.height, time: f.native_time, block: h.block_root(), roots: s.roots() })
}

impl TermIndex {
    /// Establish the pre-activation boundary once. Missing history must
    /// never be replaced with an empty book at an arbitrary checkpoint.
    pub fn start(h: &SignedBlockHeader, f: &StateCommitment, state: &State) -> Result<Self, ExecError> {
        require(
            h.rule_version == 18
                && h.network_id != ZERO32
                && state.range(&decisions::HISTORY.to_be_bytes(), None, 1).map_err(AccessError::State)?.is_empty(),
        )?;
        Ok(Self { tip: Some(bind(h, f, state)?), network: h.network_id, book: Arc::default() })
    }

    /// Consume the same prepared transition used for the branch's
    /// principal numbering. No sparse list of claimed changes is accepted.
    /// A failed update invalidates this copy even if the caller ignores it.
    pub fn push(
        &mut self,
        h: &SignedBlockHeader,
        f: &StateCommitment,
        before: &State,
        after: &State,
        delta: &Prepared,
    ) -> Result<(), ExecError> {
        let prior = self.tip.take().ok_or_else(bad)?;
        let now = bind(h, f, after)?;
        require(
            h.parent_root == prior.block
                && h.network_id == self.network
                && h.rule_version >= 19
                && prior.height.checked_add(1) == Some(now.height)
                && prior.time < now.time
                && !before.is_witness()
                && before.roots() == prior.roots
                && before.is_base_of(delta)
                && delta.roots() == now.roots,
        )?;
        // The last strictly pre-expiry sample is the preceding block.
        // The End event uses the actual covering checkpoint, including a
        // block exactly on the deadline, even across skipped slots.
        while let Some((&(end, id), _)) = self.book.due.first_key_value() {
            if end > now.time {
                break;
            }
            let book = Arc::make_mut(&mut self.book);
            require(end > prior.time && book.due.remove(&(end, id)).is_some())?;
            let row = book.rows.get_mut(&id).ok_or_else(bad)?;
            row.check_last(before)?;
            row.end = Some(if now.time == end { now } else { prior });
            require(book.grants.remove(&row.receipt.grant_id) == Some(id))?;
            book.close(id)?;
        }
        for (key, value) in delta.diff() {
            let Some(prefix) = key.get(..2) else { return Err(bad()) };
            match u16::from_be_bytes([prefix[0], prefix[1]]) {
                keys::family::CAPABILITY if !self.book.grants.is_empty() => {
                    let grant: B32 = key[2..].try_into().map_err(|_| bad())?;
                    if let Some(&id) = self.book.grants.get(&grant) {
                        let row = Arc::make_mut(&mut self.book).rows.get_mut(&id).ok_or_else(bad)?;
                        let latest = typed::from_value::<Capability>(value.as_deref().ok_or_else(bad)?)?;
                        row.observe(&latest, now)?;
                    }
                }
                decisions::HISTORY => {
                    require(
                        key.len() == 38 && value.is_some() && before.get(key).map_err(AccessError::State)?.is_none(),
                    )?;
                    let who = key[2..34].try_into().map_err(|_| bad())?;
                    let n = u32::from_be_bytes(key[34..].try_into().map_err(|_| bad())?);
                    Arc::make_mut(&mut self.book).install(after, self.network, now, (who, n))?;
                }
                keys::family::CHAMPION_TERM_KEY if key.len() == 38 => {
                    let who = key[2..34].try_into().map_err(|_| bad())?;
                    let term = u32::from_be_bytes(key[34..].try_into().map_err(|_| bad())?);
                    if let Some(row) = term.checked_add(1).and_then(|n| self.book.rows.get(&(who, n))) {
                        let tk = typed::from_value::<ChampionTermKey>(value.as_deref().ok_or_else(bad)?)?;
                        require(tk == row.key)?;
                    }
                }
                keys::family::CHAMPION_RELEASE if key.len() == 34 => {
                    let who: B32 = key[2..].try_into().map_err(|_| bad())?;
                    if self.book.last.contains_key(&who) {
                        require(before.get(key).map_err(AccessError::State)? == *value)?;
                    }
                }
                _ => {}
            }
        }
        self.tip = Some(now);
        Ok(())
    }
}

impl Book {
    // The previous prefix and each accepted header bind both roots, the
    // complete receipt, grant, key, policy evidence and placement. Absence
    // of an earlier withdrawal is proved by the contiguous applied diffs.
    fn close(&mut self, id: Revision) -> Result<(), ExecError> {
        let (who, n) = id;
        let previous = self.completed.get(&who).copied().unwrap_or(0);
        require(previous.checked_add(1) == Some(n))?;
        let prefix = self.prefix(who, previous)?;
        let row = self.rows.get_mut(&id).ok_or_else(bad)?;
        let end = row.end.ok_or_else(bad)?;
        row.prefix = Abi::tagged("6529.ChampionElectionTerm.v1")
            .bytes32(&prefix)
            .bytes32(&who)
            .uint(n.into())
            .bytes32(&row.installed.block)
            .bytes32(&row.revoked.map_or(ZERO32, |a| a.block))
            .bytes32(&end.block)
            .uint(row.veto.unwrap_or_default().into())
            .hash();
        require(row.prefix != ZERO32)?;
        // An otherwise eligible grant withdrawn later was still the first
        // opportunity. Once installed, its place is never given to another.
        if row.veto.is_none() && row.revoked != Some(row.installed) {
            require(self.eligible.insert(id, ()).is_none())?;
        }
        self.completed.insert(who, n);
        Ok(())
    }

    fn prefix(&self, who: B32, n: u32) -> Result<B32, ExecError> {
        if n == 0 {
            return Ok(ZERO32);
        }
        let p = self.rows.get(&(who, n)).ok_or_else(bad)?;
        require(p.end.is_some() && p.prefix != ZERO32)?;
        Ok(p.prefix)
    }

    fn install(&mut self, state: &State, net: B32, at: TermAnchor, id: Revision) -> Result<(), ExecError> {
        let (who, n) = id;
        let (c, seats) = decisions::previous(state, &who, n).map_err(|_| bad())?.ok_or_else(bad)?;
        let prior = self.last.get(&who).copied().unwrap_or(0);
        require(
            prior.checked_add(1) == Some(n)
                && n == c.revision
                && c.term == prior
                && c.network == net
                && c.at.height == at.height
                && c.at.ordinal == 0
                && seats.is_empty(),
        )?;
        if prior > 0 {
            let prev = self.rows.get(&(who, prior)).ok_or_else(bad)?;
            require(
                prev.end.is_some()
                    && prev.installed.height < at.height
                    && prev.receipt.day <= c.day
                    && prev.receipt.group_key != c.group_key
                    && prev.receipt.commitments != c.commitments
                    && prev.receipt.grant_id != c.grant_id
                    && prev.receipt.key_id != c.key_id
                    && prev.receipt.source != c.source
                    && prev.receipt.transcript != c.transcript,
            )?;
        }
        let r: ChampionRelease = typed::get_present(state, &keys::champion_release(&who), "missing term release")?;
        let tk: ChampionTermKey =
            typed::get_present(state, &keys::champion_term_key(&who, c.term), "missing term key")?;
        let grant: Capability = typed::get_present(state, &keys::capability(&c.grant_id), "missing term grant")?;
        let start = term_start(r.time_ms, c.term).ok_or_else(bad)?;
        let expires = grant.expires_at.min(start.checked_add(CHAMPION_TERM_MS).ok_or_else(bad)?);
        require(
            c.grant_id == tk.grant_id
                && c.key_id == tk.key_id
                && start <= at.time
                && expires > at.time
                && grant.grantor == who
                && grant.grantee == c.key_id
                && grant.created_height < at.height
                && grant.not_before <= at.time
                && matches!(grant.status, Capability::ACTIVE | Capability::REVOKED),
        )?;
        // A rule denial is local to the payment range that asks about
        // this revision. It cannot invalidate an accepted appointment.
        match decisions::validate_session(&c, r.time_ms, at.time, &grant, &tk) {
            Ok(()) => {}
            Err(Fail::Stop(e)) => return Err(e),
            Err(e) => {
                require(self.invalid.insert(id, e).is_none())?;
            }
        }
        let p: Principal = typed::get_present(state, &keys::principal(&who), "missing term principal")?;
        let veto = if frozen_read(state, &who, at.time).map_err(|_| bad())? {
            Some(0x3108)
        } else if !p.is_champion() || p.status != Principal::ACTIVE {
            Some(codes::TARGET_INACTIVE)
        } else {
            None
        };
        let revoked = (grant.status == Capability::REVOKED).then_some(at);
        let row = TermProof { receipt: c, key: tk, grant, installed: at, revoked, end: None, veto, prefix: ZERO32 };
        require(
            self.due.insert((expires, id), ()).is_none()
                && self.grants.insert(c.grant_id, id).is_none()
                && self.rows.insert(id, row).is_none(),
        )?;
        self.last.insert(who, n);
        Ok(())
    }
}

impl TermProof {
    fn observe(&mut self, latest: &Capability, now: TermAnchor) -> Result<(), ExecError> {
        let g = &self.grant;
        require(
            g.grantor == latest.grantor
                && g.grantee_kind == latest.grantee_kind
                && g.grantee == latest.grantee
                && g.ops == latest.ops
                && g.flags == latest.flags
                && g.not_before == latest.not_before
                && g.expires_at == latest.expires_at
                && g.created_height == latest.created_height
                && g.accept_mode == latest.accept_mode
                && g.predecessor == latest.predecessor
                && g.version <= latest.version
                && matches!(latest.status, Capability::ACTIVE | Capability::REVOKED),
        )?;
        match latest.status {
            Capability::REVOKED => {
                self.revoked.get_or_insert(now);
            }
            _ => require(self.revoked.is_none())?,
        }
        Ok(())
    }

    fn check_last(&self, s: &State) -> Result<(), ExecError> {
        let Some(revoked) = self.revoked else { return Ok(()) };
        let key = keys::session_key(&self.receipt.champion, &self.receipt.key_id);
        let Some(bytes) = s.get(&key).map_err(AccessError::State)? else { return Ok(()) };
        let k = typed::from_value::<SessionKey>(&bytes)?;
        if k.grant_id == self.receipt.grant_id {
            require(
                k.status == SessionKey::REVOKED
                    && k.key_type == 2
                    && k.public_key.as_slice() == self.receipt.group_key.as_slice()
                    && k.added_height == self.grant.created_height
                    && k.revoked_height == revoked.height,
            )?;
        }
        Ok(())
    }
}

impl TermIndex {
    fn last_completed(&self, champion: &B32) -> u32 {
        self.book.completed.get(champion).copied().unwrap_or(0)
    }

    fn first_term(&self, champion: &B32, first: u32, last: u32) -> Result<(B32, Option<&TermProof>), Fail> {
        let tip = self.tip.ok_or_else(bad)?;
        require(first > 0 && first <= last && last <= self.last_completed(champion))?;
        let bounds = (*champion, first)..=(*champion, last);
        if let Some((_, denial)) = self.book.invalid.range(bounds.clone()).next() {
            return Err(denial.clone());
        }
        let prior = self.book.prefix(*champion, first - 1)?;
        let through = self.book.prefix(*champion, last)?;
        let candidate = self
            .book
            .eligible
            .range(bounds)
            .next()
            .map(|(id, _)| {
                let row = self.book.rows.get(id).ok_or_else(bad)?;
                require(
                    row.end.is_some()
                        && row.prefix != ZERO32
                        && row.veto.is_none()
                        && row.revoked != Some(row.installed)
                        && row.receipt.champion == id.0
                        && row.receipt.revision == id.1,
                )?;
                Ok::<_, ExecError>(row)
            })
            .transpose()?;
        let digest = Abi::tagged("6529.ChampionElectionRange.v1")
            .bytes32(&self.network)
            .bytes32(&tip.block)
            .bytes32(champion)
            .uint(first.into())
            .uint(last.into())
            .bytes32(&prior)
            .bytes32(&through)
            .uint(candidate.map_or(0, |p| p.receipt.revision).into())
            .hash();
        require(digest != ZERO32)?;
        Ok((digest, candidate))
    }
}

impl Timeline<'_> {
    fn selected_terms(&self) -> Result<&TermIndex, Fail> {
        let idx = self.view().terms().ok_or_else(bad)?;
        let anchor = idx.tip.ok_or_else(bad)?;
        let p = self.parent();
        require(
            anchor.height == p.height
                && anchor.time == p.time_ms
                && anchor.block == p.root
                && anchor.roots == self.state.roots()
                && p.network == idx.network,
        )?;
        Ok(idx)
    }

    pub(crate) fn last_completed(&self, champion: &B32) -> Result<u32, Fail> {
        Ok(self.selected_terms()?.last_completed(champion))
    }

    // Only completed, contiguous ranges. The caller evaluates the exact
    // close term separately. Subsequent terms use eligibility at install.
    pub(crate) fn first_term(&self, champion: &B32, first: u32, last: u32) -> Result<(B32, Option<&TermProof>), Fail> {
        self.selected_terms()?.first_term(champion, first, last)
    }
}
