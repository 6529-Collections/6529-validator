//! Bounded opening evidence. The immutable reservation selects the policy.
//! The domain selects the exact ordered acts. The original authorized state
//! supplies the session and caps. Nothing here authorizes a payment.
use super::*;

const TAG: u8 = 25;
const MAX_ACTS: usize = 8;
const ACT_BYTES: usize = 8 + 4 + 2 + 2 + 32 + 16 + 32 + 32 + 32 + 8;
const MAX_BYTES: usize = 2_048;

pub(super) struct Row {
    pub vote: B32,
    pub receipt: B32,
    pub founder: B32,
    pub protected: u32,
    pub charter: B32,
    pub terms: Terms,
    pub limits: Limits,
    pub original: Session,
    pub deadline: u64,
    pub assignment: B32,
    pub asset: B32,
    pub acts: Vec<Act>,
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Fail> {
    let (v, rest) = bytes.split_at_checked(N).ok_or_else(invariant)?;
    *bytes = rest;
    v.try_into().map_err(|_| invariant())
}

fn boolean(bytes: &mut &[u8]) -> Result<bool, Fail> {
    match take::<1>(bytes)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invariant()),
    }
}

fn decode_act(bytes: &mut &[u8]) -> Result<Act, Fail> {
    Ok(Act {
        wake: u64::from_be_bytes(take(bytes)?),
        mandate: u32::from_be_bytes(take(bytes)?),
        index: u16::from_be_bytes(take(bytes)?),
        kind: u16::from_be_bytes(take(bytes)?),
        recipient: take(bytes)?,
        amount: u128::from_be_bytes(take(bytes)?),
        leaf: take(bytes)?,
        runner: take(bytes)?,
        auditor: take(bytes)?,
        expires: u64::from_be_bytes(take(bytes)?),
    })
}

fn append_act(v: &mut Vec<u8>, a: &Act) {
    v.extend(a.wake.to_be_bytes());
    v.extend(a.mandate.to_be_bytes());
    v.extend(a.index.to_be_bytes());
    v.extend(a.kind.to_be_bytes());
    v.extend(a.recipient);
    v.extend(a.amount.to_be_bytes());
    v.extend(a.leaf);
    v.extend(a.runner);
    v.extend(a.auditor);
    v.extend(a.expires.to_be_bytes());
}

impl Row {
    fn encode(&self) -> Result<Vec<u8>, Fail> {
        if !(1..=MAX_ACTS).contains(&self.acts.len()) {
            return Err(invariant());
        }
        let mut v = tag(PENDING).to_vec();
        v.push(TAG);
        v.extend(self.vote);
        v.extend(self.receipt);
        v.extend(self.founder);
        v.extend(self.protected.to_be_bytes());
        v.extend(self.charter);
        let t = self.terms;
        v.extend(t.group);
        v.extend(t.version.to_be_bytes());
        v.push(t.mode);
        v.extend(t.duration_ms.to_be_bytes());
        v.extend(t.quorum_bps.to_be_bytes());
        v.extend([u8::from(t.exclude_shared), u8::from(t.exclude_champions)]);
        let l = self.limits;
        for x in [l.per_act, l.per_day, l.total_out, l.max_fee] {
            v.extend(x.to_be_bytes());
        }
        v.extend(l.bytes.to_be_bytes());
        v.extend(l.work.to_be_bytes());
        v.extend(self.original.id);
        for x in [self.original.ordinal, self.original.starts, self.original.ends, self.deadline] {
            v.extend(x.to_be_bytes());
        }
        v.extend(self.assignment);
        v.extend(self.asset);
        v.push(u8::try_from(self.acts.len()).map_err(|_| invariant())?);
        for a in &self.acts {
            append_act(&mut v, a);
        }
        if v.len() + 32 > MAX_BYTES {
            return Err(invariant());
        }
        Ok(v)
    }

    fn decode(mut bytes: &[u8]) -> Result<Self, Fail> {
        let b = &mut bytes;
        if take::<4>(b)? != tag(PENDING) || take::<1>(b)? != [TAG] {
            return Err(invariant());
        }
        let vote = take(b)?;
        let receipt = take(b)?;
        let founder = take(b)?;
        let protected = u32::from_be_bytes(take(b)?);
        let charter = take(b)?;
        let terms = Terms {
            group: take(b)?,
            version: u32::from_be_bytes(take(b)?),
            mode: take::<1>(b)?[0],
            duration_ms: u64::from_be_bytes(take(b)?),
            quorum_bps: u16::from_be_bytes(take(b)?),
            exclude_shared: boolean(b)?,
            exclude_champions: boolean(b)?,
        };
        let limits = Limits {
            per_act: u128::from_be_bytes(take(b)?),
            per_day: u128::from_be_bytes(take(b)?),
            total_out: u128::from_be_bytes(take(b)?),
            max_fee: u128::from_be_bytes(take(b)?),
            bytes: u32::from_be_bytes(take(b)?),
            work: u64::from_be_bytes(take(b)?),
        };
        let original = Session {
            id: take(b)?,
            ordinal: u64::from_be_bytes(take(b)?),
            starts: u64::from_be_bytes(take(b)?),
            ends: u64::from_be_bytes(take(b)?),
        };
        let deadline = u64::from_be_bytes(take(b)?);
        let assignment = take(b)?;
        let asset = take(b)?;
        let n = usize::from(take::<1>(b)?[0]);
        if !(1..=MAX_ACTS).contains(&n) || b.len() != n * ACT_BYTES {
            return Err(invariant());
        }
        let mut acts = Vec::with_capacity(n);
        for _ in 0..n {
            acts.push(decode_act(b)?);
        }
        if !b.is_empty() {
            return Err(invariant());
        }
        Ok(Self {
            vote,
            receipt,
            founder,
            protected,
            charter,
            terms,
            limits,
            original,
            deadline,
            assignment,
            asset,
            acts,
        })
    }

    fn check_policy(&self, d: &Domain, recipient: &B32) -> Result<(), Fail> {
        let b = &d.binding;
        ensure(self.vote == digest(d)? && self.protected == 1 && self.founder != b.champion)?;
        ensure(
            ![self.receipt, self.founder, self.charter, self.original.id, self.assignment, self.asset]
                .contains(&ZERO32),
        )?;
        ensure(self.original.starts <= b.opens && b.opens < self.original.ends)?;
        ensure(b.closes < self.deadline && self.deadline <= b.expires && self.deadline != u64::MAX)?;
        ensure(d.kind == 1 && self.terms.mode == d.mode && self.terms.quorum_bps == d.quorum_bps)?;
        ensure(b.opens.checked_add(self.terms.duration_ms) == Some(b.closes))?;
        let caps = self.limits;
        ensure(caps.per_act != 0 && caps.per_act <= caps.per_day && caps.per_day <= caps.total_out)?;
        ensure(caps.max_fee > 0 && caps.work > 0 && caps.bytes > 0)?;
        let terms =
            self.terms.document(&d.network, &self.founder, &self.asset, recipient, caps.per_act, caps.per_day)?;
        let policy = ClosePolicy {
            terms,
            exclude_shared: self.terms.exclude_shared,
            exclude_champions: self.terms.exclude_champions,
        };
        ensure(policy.commitment() == d.policy)
    }

    pub(super) fn verify(self, d: &Domain) -> Result<Parties, Fail> {
        let b = &d.binding;
        let first = self.acts.first().ok_or_else(refused)?;
        let recipient = first.recipient;
        self.check_policy(d, &recipient)?;
        let expected = if d.mode == 3 { d.ranked.as_slice() } else { std::slice::from_ref(&d.action) };
        ensure(self.acts.len() == expected.len() && self.acts.len() <= MAX_ACTS)?;
        let mut roles = vec![b.champion];
        let mut affected = Vec::new();
        for (a, expected_digest) in self.acts.iter().zip(expected) {
            ensure(a.wake == first.wake && a.index == first.index && a.leaf == first.leaf)?;
            ensure(a.runner == first.runner && a.expires == first.expires)?;
            ensure(a.kind == 1 && a.mandate == 0 && a.amount != 0 && a.amount <= self.limits.per_act)?;
            ensure(a.recipient == recipient && a.recipient != b.champion && a.recipient != a.runner)?;
            ensure(a.auditor == ZERO32 && a.runner != ZERO32 && a.runner != b.champion && a.leaf != ZERO32)?;
            ensure(
                b.expires <= a.expires && a.digest(&d.network, &self.asset, &b.champion, b.version) == *expected_digest,
            )?;
            affected.push(a.recipient);
            roles.push(a.runner);
        }
        if d.mode == 3 {
            let n = u8::try_from(expected.len()).map_err(|_| invariant())?;
            ensure(keccak256_parts(&[b"6529/champion/voted-actions/v1", &[n], &expected.concat()]) == d.action)?;
        }
        roles.sort_unstable();
        roles.dedup();
        affected.sort_unstable();
        affected.dedup();
        let evidence = commitment(&self.encode()?);
        Ok(Parties { row: self, affected, roles, evidence })
    }
}

fn commitment(payload: &[u8]) -> B32 {
    keccak256_parts(&[b"6529/champion/opening-evidence/v1", payload])
}

fn linked(s: &dyn StateView, d: &Domain, row: &Row) -> Result<(), Fail> {
    let value = s.get(&super::super::origin(d)).map_err(AccessError::State)?;
    ensure(value == Some(super::super::record(&row.vote, &row.receipt)))
}

pub(super) fn store(s: &mut dyn StateWrite, d: &Domain, grant: &Parties) -> Result<(), Fail> {
    let id = digest(d)?;
    ensure(grant.row.vote == id)?;
    let key = subkey(&id, TAG);
    require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    linked(s, d, &grant.row)?;
    let mut bytes = grant.row.encode()?;
    ensure(commitment(&bytes) == grant.evidence)?;
    bytes.extend(grant.evidence);
    s.set(&key, bytes).map_err(AccessError::State)?;
    Ok(())
}

pub(super) fn read(s: &dyn StateView, d: &Domain) -> Result<Parties, Fail> {
    let key = subkey(&digest(d)?, TAG);
    let bytes = s.get(&key).map_err(AccessError::State)?.ok_or_else(refused)?;
    if !(32..=MAX_BYTES).contains(&bytes.len()) {
        return Err(invariant());
    }
    let (raw, expected) = bytes.split_at(bytes.len() - 32);
    let row = Row::decode(raw)?;
    let grant = row.verify(d)?;
    ensure(grant.evidence.as_slice() == expected)?;
    linked(s, d, &grant.row)?;
    Ok(grant)
}
