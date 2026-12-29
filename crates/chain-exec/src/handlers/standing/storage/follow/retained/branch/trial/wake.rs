//! The signed leaf omits the start root. A single-leaf post retains a
//! second committee signature over the start and the posting coordinates.
//! The ordinary poster commits to both signatures with its list CID.
use super::*;
use crate::consensus::Counted;

pub struct Wake<'a> {
    pub body: &'a [u8],
    pub start_signature: [u8; 96],
}

impl Wake<'_> {
    /// On the 30-second clock one block can land between the signed
    /// midnight state and the end of its minute. The original posting
    /// must still be the first occupied slot after the minute closes.
    pub fn between(&self, time_ms: u64) -> bool {
        self.subject().is_some_and(|(_, _, minute, _)| {
            let first = u64::from(minute) * MINUTE;
            first.is_multiple_of(DAY) && first < time_ms && time_ms < first + MINUTE
        })
    }

    /// Read only the subject and position committed by this single-leaf
    /// notice. The branch must still check the signatures and exact CID.
    pub fn subject(&self) -> Option<(B32, B32, u32, B32)> {
        let leaf = wire::parse(self.body).ok()?;
        let root = wire::root(leaf.hash, leaf.index, 1, leaf.path).ok()?;
        (leaf.index == 0).then_some((leaf.champion, leaf.poster, leaf.minute, root))
    }

    pub fn digest(&self, start: Checkpoint, key: Authorizer) -> B32 {
        Abi::tagged("6529.Trial.StoreWakeStart.v1")
            .bytes32(&start.network)
            .uint(start.rule_version.into())
            .uint(start.height.into())
            .uint(start.time_ms.into())
            .bytes32(&start.root)
            .bytes32(&key.source)
            .uint(key.height.into())
            .uint(key.transaction.into())
            .uint(key.revision.term.into())
            .uint(key.revision.revision.into())
            .bytes32(&key.revision.transcript)
            .bytes32(&keccak256(self.body))
            .hash()
    }

    pub fn cid(&self, start: Checkpoint, key: Authorizer) -> Vec<u8> {
        let bytes = [&self.digest(start, key)[..], &self.start_signature, self.body].concat();
        [&[1, 0x55, 0x12, 0x20][..], &standing::sha(&bytes)].concat()
    }
}

struct Verified {
    start: Checkpoint,
    posted: Checkpoint,
    event: Original,
    term: Appointment,
}

impl CertifiedReplay for Verified {
    fn first(&self, parent: &Checkpoint, champion: &B32, wake: u64) -> Option<(B32, Original)> {
        (parent == &self.posted && *champion == self.event.champion && wake == self.event.wake)
            .then_some((self.posted.root, self.event))
    }
    fn appointment(&self, parent: &Checkpoint, at: &Checkpoint, champion: &B32) -> Option<(B32, Appointment)> {
        (parent == &self.posted && (at == &self.start || at == &self.posted) && *champion == self.term.champion)
            .then_some((at.root, self.term))
    }
}

impl Branch<'_> {
    /// A local preview has no post-state or accepted anchor. Check every
    /// signed input against the selected branch without retaining a wake.
    /// Import must still establish payment, inclusion and the final state.
    pub fn preview_wake(
        &self,
        p: &Params,
        appointment: Paid<'_>,
        (start, last): (Accepted<'_>, Accepted<'_>),
        (a, time): (&Admitted, u64),
        wake: &Wake<'_>,
        bls: &dyn Bls,
    ) -> Check<()> {
        use crate::handlers::standing::follow::{signed_leaf, store};
        let installed = Installed::open(appointment, self, p)?;
        let begins = self.archive.at(start.header.height).ok_or(Refusal::Block)?;
        let tip = self.archive.at(last.header.height).ok_or(Refusal::Block)?;
        let leaf = wire::parse(wake.body)?;
        let end = (u64::from(leaf.minute) + 1) * MINUTE;
        if !actions::store_profile(p)
            || (a.tx.op_type, a.tx.op_version) != (champion_anchor::CODE, 1)
            || self.archive.points.last() != Some(&tip)
            || (tip != begins && (begins.height.checked_add(1) != Some(tip.height) || !wake.between(tip.time_ms)))
            || time < end
            || time >= end + 2 * u64::from(p.slot_ms)
        {
            return Err(Refusal::Block);
        }
        for (point, block) in [(begins, start), (tip, last)] {
            if block.header.try_encode().is_err()
                || block.header.block_root() != point.root
                || block.fields.hash() != block.header.state_commitment
                || block.state.roots() != (block.fields.app_state_root, block.fields.registration_root)
            {
                return Err(Refusal::Block);
            }
            let raw =
                block.state.get(&keys::st_store(&leaf.store)).map_err(|_| Refusal::Store)?.ok_or(Refusal::Store)?;
            store::before_move(&leaf, &raw, time)?;
        }
        let freeze = [&[0xe1, 0x60][..], &leaf.champion].concat();
        let bytes = last.state.get(&freeze).map_err(|_| Refusal::Frozen)?;
        if gov::freeze_on_branch(bytes.as_deref(), end).map_err(|_| Refusal::Frozen)? {
            return Err(Refusal::Frozen);
        }
        let public = installed.current(start.state, p, begins.time_ms)?;
        installed.current(last.state, p, time)?;
        let key = installed.key;
        let anchor = champion_anchor::parse(&a.tx.body, &a.tx.header, &p.rules).map_err(|_| Refusal::Anchor)?;
        if begins.time_ms != u64::from(leaf.minute) * MINUTE
            || begins.height < key.height
            || leaf.wake.checked_mul(DAY) != Some(begins.time_ms)
            || installed.id != leaf.champion
            || a.tx.header.key_id != leaf.poster
            || anchor.minute != leaf.minute
            || anchor.count != 1
            || leaf.index != 0
            || anchor.root != wire::root(leaf.hash, leaf.index, anchor.count, leaf.path)?
            || anchor.cid != wake.cid(begins, key)
        {
            return Err(Refusal::Anchor);
        }
        let digest = signed_leaf(&p.network_id, &leaf);
        if !bls.decodes_pubkey(&public)
            || bls.verify_counted(&wake.digest(begins, key), &[(&public, 1)], &wake.start_signature)
                != Counted::Verifies
            || bls.verify_counted(&digest, &[(&public, 1)], &leaf.signature) != Counted::Verifies
        {
            return Err(Refusal::Committee);
        }
        Ok(())
    }

    /// A post directly after the signed start, with no intervening block.
    pub fn retain_paid_wake(
        &mut self,
        p: &Params,
        appointment: Paid<'_>,
        start: Accepted<'_>,
        post: Paid<'_>,
        wake: &Wake<'_>,
        bls: &dyn Bls,
    ) -> Check<()> {
        self.retain_paid_wake_path(p, appointment, (start, None), post, wake, bls)
    }

    /// Reopen the signed UTC midnight state and any intervening state
    /// before the first eligible posting block. Neither a later post nor
    /// an earlier freeze witness can stand in for the original.
    pub fn retain_paid_wake_path(
        &mut self,
        p: &Params,
        appointment: Paid<'_>,
        (start, middle): (Accepted<'_>, Option<Accepted<'_>>),
        post: Paid<'_>,
        wake: &Wake<'_>,
        bls: &dyn Bls,
    ) -> Check<()> {
        let leaf = wire::parse(wake.body)?;
        let installed = Installed::open(appointment, self, p)?;
        let a = post.check(self, p, (champion_anchor::CODE, 1))?;
        let block = post.block;
        let parent = self.archive.at(block.header.height).ok_or(Refusal::Block)?;
        let begins = self.archive.at(start.header.height).ok_or(Refusal::Block)?;
        let end = (u64::from(leaf.minute) + 1) * MINUTE;
        let anchor = champion_anchor::parse(&a.tx.body, &a.tx.header, &p.rules).map_err(|_| Refusal::Anchor)?;
        let key = installed.key;
        let before = if let Some(b) = middle {
            let at = self.archive.at(b.header.height).ok_or(Refusal::Block)?;
            if begins.height.checked_add(1) != Some(at.height)
                || b.header.try_encode().is_err()
                || b.header.block_root() != at.root
                || b.header.parent_root != begins.root
                || !wake.between(at.time_ms)
            {
                return Err(Refusal::Anchor);
            }
            installed.current(b.state, p, at.time_ms)?;
            at
        } else {
            begins
        };
        if self.archive.points.last() != Some(&parent)
            || before.height.checked_add(1) != Some(parent.height)
            || start.header.try_encode().is_err()
            || start.header.block_root() != begins.root
            || block.header.parent_root != before.root
            || begins.time_ms != u64::from(leaf.minute) * MINUTE
            || begins.height < key.height
            || leaf.wake.checked_mul(DAY) != Some(begins.time_ms)
            || parent.time_ms < end
            || parent.time_ms >= end + 2 * u64::from(parent.slot_ms)
            || installed.id != leaf.champion
            || a.tx.header.key_id != leaf.poster
            || anchor.minute != leaf.minute
            || anchor.count != 1
            || leaf.index != 0
            || anchor.root != wire::root(leaf.hash, leaf.index, anchor.count, leaf.path)?
            || anchor.cid != wake.cid(begins, key)
        {
            return Err(Refusal::Anchor);
        }
        let public = installed.current(start.state, p, begins.time_ms)?;
        installed.current(block.state, p, parent.time_ms)?;
        if bls.verify_counted(&wake.digest(begins, key), &[(&public, 1)], &wake.start_signature) != Counted::Verifies {
            return Err(Refusal::Committee);
        }
        let term = Appointment {
            champion: leaf.champion,
            revision: key.revision,
            key: public,
            first_height: begins.height,
            end_height: parent.height.checked_add(1).ok_or(Refusal::Block)?,
            first_wake: leaf.wake,
            end_wake: leaf.wake.checked_add(1).ok_or(Refusal::Block)?,
        };
        let event = Original {
            champion: leaf.champion,
            wake: leaf.wake,
            previous: leaf.prior_wake,
            leaf: leaf.hash,
            start_height: begins.height,
            start_root: begins.root,
            first_seen_ms: begins.time_ms,
            revision: key.revision,
            minute: leaf.minute,
            poster: leaf.poster,
            index: leaf.index,
            post_height: parent.height,
        };
        let (authority_key, value) = binding(&p.rules, &leaf.champion, key.revision, &public);
        for state in [Some(start), middle, Some(block)].into_iter().flatten() {
            self.archive.retain(witness(state, &authority_key, &value)?)?;
            self.retain(state, Record::Store(leaf.store))?;
        }
        self.retain(block, Record::Anchor { minute: leaf.minute, poster: leaf.poster })?;
        let freeze = [&[0xe1, 0x60][..], &leaf.champion].concat();
        let at = if parent.time_ms == end { block } else { middle.unwrap_or(start) };
        self.archive.retain(Archive::witness(at.header, at.fields, at.state, &freeze)?)?;
        let replay = Verified { start: begins, posted: parent, event, term };
        self.certify(
            Incoming {
                parent,
                slot: block.header.slot.checked_add(1).ok_or(Refusal::Block)?,
                current: block.state,
                replay: &replay,
                body: wake.body,
                bls,
            },
            &CommitteeRecords(&p.rules),
        )
    }
}
