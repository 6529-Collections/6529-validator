//! Resolve an actual grant, including a grant removed by GRANT_END.
//! The accepted 1112 transaction could install only a then-live grant.
//! The ID cannot be reused or reactivated. Its final status *before*
//! expiry and, on revocation, the adjacent proved heights bound the
//! entire authorization interval. A missing proof never means "active".
use super::*;
use chain_state::state::StateWrite;

pub(super) struct Source<'s, 'a> {
    pub state: &'s State,
    pub cx: &'s Cx<'a>,
    pub timeline: &'s Timeline<'a>,
    pub champion: B32,
    pub prefix: B32,
    pub index: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Anchor {
    pub height: u64,
    pub time: u64,
    pub block: B32,
    pub roots: Roots,
}

#[derive(Clone, Copy)]
pub(super) struct Authorization {
    pub window: Window,
    pub installed: Anchor,
    pub revoked: Option<Anchor>,
    pub eligible: bool,
}

fn same_grant(before: &Capability, after: &Capability) -> bool {
    before.grantor == after.grantor
        && before.grantee_kind == after.grantee_kind
        && before.grantee == after.grantee
        && before.ops == after.ops
        && before.flags == after.flags
        && before.not_before == after.not_before
        && before.expires_at == after.expires_at
        && before.created_height == after.created_height
        && before.accept_mode == after.accept_mode
        && before.predecessor == after.predecessor
        && before.version <= after.version
        && (before.status != Capability::REVOKED || after.status == Capability::REVOKED)
        && matches!(after.status, Capability::ACTIVE | Capability::REVOKED)
}

impl Source<'_, '_> {
    fn proof(&self, at: Checkpoint, key: &[u8]) -> Result<(Roots, Option<Vec<u8>>), Fail> {
        reads(self.cx, 1)?;
        let p = self.timeline.view().proof(&at, key).ok_or_else(invariant)?;
        // View::proof serves only authenticated entries retained for this
        // branch. Check the exact key and commitment rather than accepting
        // a root supplied by an untrusted record.
        if p.proof.state_key != key
            || p.fields.height != at.height
            || p.fields.native_time != at.time_ms
            || p.fields.network_id != at.network
            || p.fields.rule_version != at.rule_version
            || p.block_root() != at.root
        {
            return Err(invariant());
        }
        Ok(((p.fields.app_state_root, p.fields.registration_root), p.proof.value))
    }

    fn read_at(&self, height: u64, key: &[u8]) -> Result<Option<Vec<u8>>, Fail> {
        if height == self.cx.block.height {
            reads(self.cx, 1)?;
            return Ok(self.state.get(key).map_err(AccessError::State)?);
        }
        Ok(self.proof(checkpoint(self.timeline, height)?, key)?.1)
    }

    pub(super) fn anchor(&self, height: u64) -> Result<Anchor, Fail> {
        if height == self.cx.block.height {
            return Ok(Anchor { height, time: self.cx.block.time_ms, block: self.prefix, roots: self.state.roots() });
        }
        let at = checkpoint(self.timeline, height)?;
        let (roots, release) = self.proof(at, &keys::champion_release(&self.champion))?;
        if release.is_none() {
            return Err(invariant());
        }
        Ok(Anchor { height, time: at.time_ms, block: at.root, roots })
    }

    fn covering_height(&self, time: u64) -> Result<u64, Fail> {
        if time == self.cx.block.time_ms {
            return Ok(self.cx.block.height);
        }
        if time > self.cx.block.time_ms {
            return Err(invariant());
        }
        let p = self.timeline.parent();
        if time >= p.time_ms {
            return Ok(p.height);
        }
        let h = self.timeline.view().height_at_or_before(&p.root, time).ok_or_else(invariant)?;
        let here = checkpoint(self.timeline, h)?;
        let next = checkpoint(self.timeline, h.checked_add(1).ok_or_else(invariant)?)?;
        if here.time_ms > time || next.time_ms <= time {
            return Err(invariant());
        }
        Ok(h)
    }

    pub(super) fn covering(&self, time: u64) -> Result<Anchor, Fail> {
        self.anchor(self.covering_height(time)?)
    }

    fn capability(&self, c: &Committee, height: u64) -> Result<Capability, Fail> {
        let raw = self.read_at(height, &keys::capability(&c.grant_id))?.ok_or_else(invariant)?;
        Ok(typed::from_value(&raw)?)
    }

    fn revoked(&self, c: &Committee, grant: &Capability, w: Window) -> Result<Option<Anchor>, Fail> {
        let last = self.covering_height(self.cx.block.time_ms.min(w.row.ends - 1))?;
        if last < c.at.height {
            return Err(invariant());
        }
        let state_at = |h| {
            let g = self.capability(c, h)?;
            if !same_grant(grant, &g) {
                return Err(invariant());
            }
            Ok(g.status == Capability::REVOKED)
        };
        if !state_at(last)? {
            return Ok(None);
        }
        let key = keys::session_key(&self.champion, &c.key_id);
        let raw = self.read_at(last, &key)?;
        let k = raw.as_deref().map(typed::from_value::<SessionKey>).transpose()?;
        let first = if let Some(key) = k.filter(|k| k.grant_id == c.grant_id) {
            if key.status != SessionKey::REVOKED
                || key.key_type != 2
                || key.public_key.as_slice() != c.group_key.as_slice()
                || key.added_height != grant.created_height
                || key.revoked_height < c.at.height
                || key.revoked_height > last
            {
                return Err(invariant());
            }
            key.revoked_height
        } else {
            // A later grant can replace a revoked session key. The
            // immutable, single-use capability still proves the first
            // revocation with at most 64 ordered reads.
            first_revocation(c.at.height, last, state_at)?
        };
        if !state_at(first)? || (first > c.at.height && state_at(first - 1)?) {
            return Err(invariant());
        }
        let revoked = self.anchor(first)?;
        valid(w.row.starts <= revoked.time && revoked.time < w.row.ends)?;
        Ok(Some(revoked))
    }

    // A temporary freeze does not extend a ballot, restart a session,
    // or authorize a second payment. Use the selected ancestor at close
    // and the actual pre-envelope state separately.
    pub(super) fn standing(&self, close: u64) -> Result<(), Fail> {
        if let Some(code) = self.veto(self.covering_height(close)?, close)? {
            return Err(Fail::field(code, 0));
        }
        if let Some(code) = self.veto(self.cx.block.height, self.cx.block.time_ms)? {
            return Err(Fail::field(code, 0));
        }
        Ok(())
    }

    fn veto(&self, height: u64, time: u64) -> Result<Option<u16>, Fail> {
        let mut rows = State::new();
        for key in [keys::principal(&self.champion), governance::Freeze::key(&self.champion)] {
            if let Some(v) = self.read_at(height, &key)? {
                rows.set(&key, v).map_err(AccessError::State)?;
            }
        }
        let principal = typed::get::<typed::Principal, _>(&rows, &keys::principal(&self.champion))?;
        Ok(if governance::frozen_read(&rows, &self.champion, time)? {
            Some(0x3108)
        } else if !principal.is_champion() || principal.status != typed::Principal::ACTIVE {
            Some(codes::TARGET_INACTIVE)
        } else {
            None
        })
    }

    pub(super) fn resolve(
        &self,
        c: &Committee,
        release: u64,
        close: u64,
        original: bool,
    ) -> Result<Authorization, Fail> {
        valid(
            c.network == self.timeline.network()
                && c.champion == self.champion
                && (c.at.height < self.cx.block.height
                    || (c.at.height == self.cx.block.height && c.at.transaction < self.index)),
        )?;
        let installed = self.anchor(c.at.height)?;
        reads(self.cx, 1)?;
        let tk = typed::get::<ChampionTermKey, _>(self.state, &keys::champion_term_key(&c.champion, c.term))?;
        let grant = self.capability(c, c.at.height)?;
        valid(matches!(grant.status, Capability::ACTIVE | Capability::REVOKED))?;
        let window = window(c, release, installed.time, &grant, &tk)?;
        let revoked = self.revoked(c, &grant, window)?;
        // The opening receipt itself proves the original authority was
        // live. A later withdrawal is an explicit edge, not a rewritten
        // opening. For successors use eligibility at max(close, start).
        let start = window.row.starts;
        let at = if close < window.row.ends { start.max(close) } else { start };
        let eligible =
            original || (revoked.is_none_or(|r| r.time > at) && self.veto(self.covering_height(at)?, at)?.is_none());
        Ok(Authorization { window, installed, revoked, eligible })
    }
}

fn first_revocation(mut lo: u64, mut hi: u64, mut revoked: impl FnMut(u64) -> Result<bool, Fail>) -> Result<u64, Fail> {
    if lo > hi {
        return Err(invariant());
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if revoked(mid)? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}
// Monotone grant-state search is only used if an approved key was
// subsequently registered again. A missing proof anywhere in the search
// must abort, rather than returning a guessed revocation boundary.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_search_is_bounded_even_at_the_last_possible_height() {
        for cut in [0, 1, 2, 1 << 48, u64::MAX - 1, u64::MAX] {
            let mut reads = 0;
            let first = first_revocation(0, u64::MAX, |at| {
                reads += 1;
                Ok(at >= cut)
            })
            .unwrap();
            assert_eq!(first, cut);
            assert!(reads <= 64);
        }
        assert!(first_revocation(22, 21, |_| Ok(true)).is_err());
        assert!(matches!(first_revocation(7, 57, |_| Err(invariant())), Err(Fail::Stop(_))));
    }
}
