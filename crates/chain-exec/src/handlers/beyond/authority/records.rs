//! Parties fixed by a work's draft and the permanent record for each used act.
use crate::error::{ExecError, Fail};
use chain_state::{
    keys::KeyBuilder,
    records::AccessError,
    state::{StateView, StateWrite},
};
use chain_tx::{
    hash::{keccak256, B32, ZERO32},
    schema::Reader,
};

const TERMS: u16 = 0x1b01;
const SPENT: u16 = 0x1b09;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkTerms {
    pub profile: u8,
    pub features: u32,
    pub parties: Vec<Party>,
}

impl Default for WorkTerms {
    fn default() -> Self {
        // Earlier works have the art profile and only its original features.
        Self { profile: 1, features: 0x03ff, parties: Vec::new() }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Party {
    pub kind: u8,
    pub flags: u8,
    pub reference: B32,
    pub class_index: u8,
    pub serial: u64,
    pub a: u16,
    pub b: u16,
    pub ms: u64,
    pub min_score: i64,
    pub next_ref: B32,
    pub next_version: u32,
    pub next_ms: u64,
    pub act_by: B32,
    pub act_wallet: B32,
}

impl Party {
    pub fn group_version(&self) -> u32 {
        u32::from(self.a) | (u32::from(self.b) << 16)
    }

    fn write(&self, b: &mut Vec<u8>) {
        b.extend([self.kind, self.flags]);
        b.extend(self.reference);
        b.push(self.class_index);
        b.extend(self.serial.to_be_bytes());
        b.extend(self.a.to_be_bytes());
        b.extend(self.b.to_be_bytes());
        b.extend(self.ms.to_be_bytes());
        b.extend(self.min_score.to_be_bytes());
        b.extend(self.next_ref);
        b.extend(self.next_version.to_be_bytes());
        b.extend(self.next_ms.to_be_bytes());
        b.extend(self.act_by);
        b.extend(self.act_wallet);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            kind: r.u8()?,
            flags: r.u8()?,
            reference: r.b32()?,
            class_index: r.u8()?,
            serial: r.u64()?,
            a: r.u16()?,
            b: r.u16()?,
            ms: r.u64()?,
            min_score: r.u64()? as i64,
            next_ref: r.b32()?,
            next_version: r.u32()?,
            next_ms: r.u64()?,
            act_by: r.b32()?,
            act_wallet: r.b32()?,
        })
    }
}

pub fn terms_key(w: &B32) -> Vec<u8> {
    KeyBuilder::new(TERMS).b32(w).build()
}

pub fn spent_key(w: &B32, act: &B32) -> Vec<u8> {
    KeyBuilder::new(SPENT).b32(w).b32(act).build()
}

fn read_terms(bytes: &[u8]) -> Result<WorkTerms, u16> {
    let mut r = Reader::new(bytes);
    if r.u16()? != TERMS || r.u16()? != 1 {
        return Err(1);
    }
    let profile = r.u8()?;
    if !(1..=8).contains(&profile) {
        return Err(1);
    }
    let features = r.u32()?;
    let count = r.len_prefix(16)?;
    let parties = (0..count).map(|_| Party::read(&mut r)).collect::<Result<Vec<_>, _>>()?;
    r.finish()?;
    Ok(WorkTerms { profile, features, parties })
}

fn encode_terms(t: &WorkTerms) -> Result<Vec<u8>, Fail> {
    if t.parties.len() > 16 {
        return Err(ExecError::Invariant("work party count above its record limit").into());
    }
    let mut b = Vec::with_capacity(13 + 171 * t.parties.len());
    b.extend(TERMS.to_be_bytes());
    b.extend(1u16.to_be_bytes());
    b.push(t.profile);
    b.extend(t.features.to_be_bytes());
    b.extend((t.parties.len() as u32).to_be_bytes());
    for p in &t.parties {
        p.write(&mut b);
    }
    Ok(b)
}

/// During declaration only, version 2 wraps the phase and account bitmap
/// around the original version 1 record. An earlier work can add declarations
/// without explicit terms. In that case the wrapper ends after the bitmap.
#[derive(Default)]
struct StoredTerms {
    index: Option<[u8; 33]>,
    declared: Option<WorkTerms>,
}

fn decode(bytes: &[u8]) -> Result<StoredTerms, u16> {
    let mut r = Reader::new(bytes);
    if r.u16()? != TERMS {
        return Err(1);
    }
    match r.u16()? {
        1 => Ok(StoredTerms { index: None, declared: Some(read_terms(bytes)?) }),
        2 => {
            let index: [u8; 33] = r.take(33)?.try_into().map_err(|_| 1u16)?;
            // Phase 1 is WORK_CREATE with terms. Accounts start at phase 4
            // and index zero is reserved in all phases.
            let accounts = index[1..].iter().any(|x| *x != 0);
            if !(1..=7).contains(&index[0])
                || index[1] & 1 != 0
                || (index[0] < 4 && accounts)
                || (matches!(index[0], 4 | 6) && !accounts)
            {
                return Err(1);
            }
            let declared =
                if r.remaining() == 0 && index[0] != 1 { None } else { Some(read_terms(r.take(r.remaining())?)?) };
            Ok(StoredTerms { index: Some(index), declared })
        }
        _ => Err(1),
    }
}

fn stored(s: &dyn StateView, w: &B32) -> Result<StoredTerms, Fail> {
    let Some(bytes) = s.get(&terms_key(w)).map_err(AccessError::State)? else { return Ok(StoredTerms::default()) };
    decode(&bytes).map_err(|_| ExecError::Invariant("invalid work terms").into())
}

pub fn declared(s: &dyn StateView, w: &B32) -> Result<bool, Fail> {
    Ok(stored(s, w)?.declared.is_some())
}

pub fn terms(s: &dyn StateView, w: &B32) -> Result<WorkTerms, Fail> {
    Ok(stored(s, w)?.declared.unwrap_or_default())
}

/// The index helps enumerate declarations but is not itself a signed term.
pub fn terms_hash(s: &dyn StateView, w: &B32) -> Result<B32, Fail> {
    match stored(s, w)?.declared {
        Some(t) => Ok(keccak256(&encode_terms(&t)?)),
        None => Ok(ZERO32),
    }
}

pub fn put_terms(s: &mut dyn StateWrite, w: &B32, t: &WorkTerms) -> Result<(), Fail> {
    s.set(&terms_key(w), encode_terms(t)?).map_err(AccessError::State)?;
    Ok(())
}

pub(in crate::handlers::beyond) fn index(s: &dyn StateView, w: &B32) -> Result<[u8; 33], Fail> {
    Ok(stored(s, w)?.index.unwrap_or([0; 33]))
}

pub(in crate::handlers::beyond) fn set_index(s: &mut dyn StateWrite, w: &B32, ix: [u8; 33]) -> Result<(), Fail> {
    let mut b = Vec::with_capacity(37);
    b.extend(TERMS.to_be_bytes());
    b.extend(2u16.to_be_bytes());
    b.extend(ix);
    if let Some(t) = stored(s, w)?.declared {
        b.extend(encode_terms(&t)?);
    }
    s.set(&terms_key(w), b).map_err(AccessError::State)?;
    Ok(())
}

pub(in crate::handlers::beyond) fn finish_draft(s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
    let row = stored(s, w)?;
    if row.index.is_some() {
        match row.declared {
            Some(t) => put_terms(s, w, &t)?,
            None => discard(s, w)?,
        }
    }
    Ok(())
}

pub fn discard(s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
    let k = terms_key(w);
    if s.get(&k).map_err(AccessError::State)?.is_some() {
        s.delete(&k).map_err(AccessError::State)?;
    }
    Ok(())
}

/// Read the reference in force at the start of the operation. A scheduled
/// replacement changes a group's reference and version together.
pub fn party(s: &dyn StateView, w: &B32, i: u8, now: u64) -> Result<Party, Fail> {
    let absent = || Fail::field(0x3802, 0);
    let mut p =
        terms(s, w)?.parties.into_iter().nth(usize::from(i.checked_sub(1).ok_or_else(absent)?)).ok_or_else(absent)?;
    if p.next_ms != 0 && now >= p.next_ms {
        p.reference = p.next_ref;
        if p.kind == 10 {
            p.a = p.next_version as u16;
            p.b = (p.next_version >> 16) as u16;
        }
    }
    Ok(p)
}

pub(super) fn spend(s: &mut dyn StateWrite, key: &[u8], now: u64, code: u16, sender: &B32) -> Result<(), Fail> {
    let b =
        [SPENT.to_be_bytes().as_slice(), &1u16.to_be_bytes(), &now.to_be_bytes(), &code.to_be_bytes(), sender].concat();
    s.set(key, b).map_err(AccessError::State)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_terms_require_a_complete_index_and_exactly_one_optional_original() {
        let t = WorkTerms {
            profile: 8,
            features: 0x03ff,
            parties: vec![Party { kind: 1, reference: [1; 32], ..Default::default() }; 16],
        };
        let original = encode_terms(&t).unwrap();
        assert_eq!(original.len(), 13 + 16 * 171);
        assert_eq!(decode(&original).unwrap().declared.as_ref(), Some(&t));
        let mut draft = vec![0x1b, 1, 0, 2, 1];
        draft.extend([0; 32]);
        draft.extend(&original);
        for n in 0..draft.len() {
            assert!(decode(&draft[..n]).is_err(), "accepted a truncated draft of {n} bytes");
        }
        assert_eq!(decode(&draft).unwrap().declared.as_ref(), Some(&t));
        for (offset, invalid) in [(1, 2), (3, 3), (4, 0), (4, 8), (5, 1), (5, 2), (40, 2), (41, 9), (49, 17)] {
            let mut b = draft.clone();
            b[offset] = invalid;
            assert!(decode(&b).is_err(), "accepted offset {offset}");
        }
        assert!(decode(&[&draft[..37], &draft].concat()).is_err());
        assert!(decode(&[draft.as_slice(), original.as_slice()].concat()).is_err());
        let mut implicit = draft[..37].to_vec();
        for phase in [4, 6] {
            implicit[4] = phase;
            assert!(decode(&implicit).is_err());
        }
        implicit[36] = 0x80;
        let row = decode(&implicit).unwrap();
        assert!(row.declared.is_none());
        assert_eq!(row.index.unwrap(), implicit[4..]);
    }
}
