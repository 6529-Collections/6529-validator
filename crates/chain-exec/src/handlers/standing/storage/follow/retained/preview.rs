//! Inspect the existing rehearsal records at a particular committed
//! height. Their session key and public votes do not establish the
//! committee's BLS key, threshold signature or original wake.

use super::super::{authority, DAY};
use super::{Check, Checkpoint, History, Need, Refusal, View, B32, ZERO32};
use chain_state::{
    keys::{self, KeyBuilder},
    records,
};
use chain_tx::{
    champion_keys,
    hash::keccak256_parts,
    schema::{Reader, Value},
};

// The rehearsal uses raw, versioned records outside the release registry.
const FREEZE: u16 = 0xe160;
const COMMITTEE: u16 = 0xe163;
const TALLY: u16 = 0xe164;
const MEMBER_VOTE: u16 = 0xe165;
const MAX_MEMBERS: usize = 64;
const MISSING: Refusal = Refusal::Unavailable(Need::Appointment);

/// A public committee record and its recorded endorsements. The roster
/// root identifies the list a verifier still has to obtain and authenticate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committee {
    pub term: u32,
    pub revision: u32,
    pub day: u32,
    pub session_key: B32,
    pub commitments: B32,
    pub members: Vec<B32>,
    pub roster_root: B32,
    pub grant: B32,
    pub released_ms: u64,
}

impl View<'_> {
    fn raw(&self, at: &Checkpoint, key: &[u8], need: Need) -> Check<Option<&[u8]>> {
        let missing = Refusal::Unavailable(need);
        let proof = self.row(at, key).ok_or(missing)?;
        let Some(value) = proof.proof.value.as_deref() else {
            return Ok(None);
        };
        if value.len() < 4 || value[..2] != key[..2] || value[2..4] != [0, 1] {
            return Err(missing);
        }
        Ok(Some(&value[4..]))
    }

    fn fields(&self, at: &Checkpoint, key: &[u8]) -> Check<Vec<Value>> {
        let proof = self.row(at, key).ok_or(MISSING)?;
        let value = proof.proof.value.as_deref().ok_or(MISSING)?;
        records::decode_value_at(key, value).map_err(|_| MISSING)
    }

    /// Read the committee of this exact height. Prove every possible
    /// member vote, including non-votes, against the same block. Never use
    /// a later grant, replacement committee or current roster to fill a gap.
    pub fn preview_committee(&self, at: &Checkpoint, champion: &B32) -> Check<Committee> {
        if chain_tx::rules::joint_version(at.rule_version) != 19 || *champion == ZERO32 {
            return Err(MISSING);
        }
        let key = KeyBuilder::new(COMMITTEE).b32(champion).build();
        let bytes = self.raw(at, &key, Need::Appointment)?.ok_or(MISSING)?;
        let mut input = Reader::new(bytes);
        let malformed = |_| Refusal::Committee;
        let term = input.u32().map_err(malformed)?;
        let revision = input.u32().map_err(malformed)?;
        let day = input.u32().map_err(malformed)?;
        let session_key = input.b32().map_err(malformed)?;
        let commitments = input.b32().map_err(malformed)?;
        let count = usize::from(input.u8().map_err(malformed)?);
        if !(3..=MAX_MEMBERS).contains(&count)
            || input.remaining() != count * 32
            || revision == 0
            || session_key == ZERO32
            || commitments == ZERO32
            || u64::from(day) > at.time_ms / DAY
        {
            return Err(Refusal::Committee);
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let member = input.b32().map_err(malformed)?;
            if member == ZERO32 || *champion == member || members.last().is_some_and(|last| *last >= member) {
                return Err(Refusal::Committee);
            }
            members.push(member);
        }
        let release = self.fields(at, &keys::champion_release(champion))?;
        let [slot, released] = release.as_slice() else {
            return Err(MISSING);
        };
        let slot = u64::try_from(slot.as_uint().ok_or(MISSING)?).map_err(|_| MISSING)?;
        let released_ms = u64::try_from(released.as_uint().ok_or(MISSING)?).map_err(|_| MISSING)?;
        let key = self.fields(at, &keys::champion_term_key(champion, term))?;
        let [held_key, grant, time] = key.as_slice() else {
            return Err(MISSING);
        };
        let grant = grant.as_b32().ok_or(MISSING)?;
        let time = u64::try_from(time.as_uint().ok_or(MISSING)?).map_err(|_| MISSING)?;
        if self.archive.schedule.slot_start_ms(slot) != Some(released_ms)
            || champion_keys::term_of(released_ms, at.time_ms) != Some(term)
            || held_key.as_b32() != Some(session_key)
            || grant == ZERO32
            || !(released_ms..=at.time_ms).contains(&time)
        {
            return Err(Refusal::Committee);
        }
        let roster_key = keys::roster(day);
        let roster = self.fields(at, &roster_key)?;
        let field = |name| records::field(keys::family::ROSTER, &roster, name).map_err(|_| MISSING);
        let roster_root = field("rosterRoot")?.as_b32().ok_or(MISSING)?;
        let size = field("keys")?.as_uint().ok_or(MISSING)?;
        if roster_root == ZERO32 || !(count as u128..=MAX_MEMBERS as u128).contains(&size) {
            return Err(Refusal::Committee);
        }
        if u64::from(day) == at.time_ms / DAY
            && self.row(at, &roster_key).ok_or(MISSING)?.fields.roster_root != roster_root
        {
            return Err(Refusal::Committee);
        }

        let digest = keccak256_parts(&[b"6529/champion/reshare/v1", &at.network, champion, bytes]);
        let tally = KeyBuilder::new(TALLY).b32(&digest).build();
        let threshold = count / 2 + 1;
        if self.raw(at, &tally, Need::Appointment)? != Some(&[threshold as u8][..]) {
            return Err(Refusal::Committee);
        }
        let mut votes = 0;
        for member in &members {
            let key = KeyBuilder::new(MEMBER_VOTE).b32(champion).u32(term).u32(revision).u32(day).b32(member).build();
            if let Some(value) = self.raw(at, &key, Need::Appointment)? {
                let vote = B32::try_from(value).map_err(|_| Refusal::Committee)?;
                if vote == digest {
                    votes += 1;
                }
            }
        }
        if votes != threshold {
            return Err(Refusal::Committee);
        }
        Ok(Committee { term, revision, day, session_key, commitments, members, roster_root, grant, released_ms })
    }

    /// Query the preview's E160 evidence at the time in question. The
    /// canonical reader still requires an independent 140E witness.
    pub fn preview_frozen_at(&self, champion: &B32, time_ms: u64) -> Check<bool> {
        let missing = Refusal::Unavailable(Need::Freeze);
        let height = self.height_at_or_before(&self.parent.root, time_ms).ok_or(missing)?;
        let at = self.archive.at(height).ok_or(missing)?;
        if chain_tx::rules::joint_version(at.rule_version) != 19 || *champion == ZERO32 {
            return Err(missing);
        }
        let key = KeyBuilder::new(FREEZE).b32(champion).build();
        let Some(raw) = self.raw(&at, &key, Need::Freeze)? else {
            return Ok(false);
        };
        if raw.len() != 288 || raw[80..].iter().any(|x| *x != 0) {
            return Err(missing);
        }
        let mut input = Reader::new(raw);
        let mut intervals = [0; 4];
        for item in &mut intervals {
            *item = input.u64().map_err(|_| missing)?;
        }
        authority::frozen(intervals, time_ms)
    }
}
