//! Detached P61 term evidence V2. Separate wire and domains from V1.
//! Parsing, comparison and hash construction only. No signing, installation,
//! grant creation, release, payment or derived authority from untrusted input.
use chain_tx::{
    champion_keys::{in_reach, term_of, term_start},
    codes,
    hash::{keccak256, Abi, B32, ZERO32},
    ids::key_id,
    schema::Reader,
    sig::is_enrollable_ed25519_key,
};

const V2: u8 = 2;
const OP: u16 = 0x1112;
pub(crate) const DRAW: u8 = 1;
pub(crate) const PREVIOUS: u8 = 2;
const MAL: u16 = codes::MALFORMED;
const BAD: u16 = codes::FIELD_RULE;

// All integers are fixed-width unsigned big-endian. The only variable
// proof field is derived from independently authenticated holder count.
macro_rules! field {
    (out $v:ident $f:expr, B32) => {
        $v.extend_from_slice(&$f)
    };
    (out $v:ident $f:expr, $n:ident) => {
        $v.extend_from_slice(&$f.to_be_bytes())
    };
    (read $r:ident, B32) => {
        $r.b32()?
    };
    (read $r:ident, $n:ident) => {
        $r.$n()?
    };
}
macro_rules! fields {
    ($($name:ident : $ty:ident),+ $(,)?) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub(crate) struct Statement { $(pub $name: $ty,)+ }
        impl Statement {
            pub(crate) fn encode(&self) -> Vec<u8> {
                let mut out = vec![V2];
                $(field!(out out self.$name, $ty);)+
                out
            }
            fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
                if r.u8()? != V2 { return Err(MAL); }
                let s = Self { $($name: field!(read r, $ty),)+ };
                s.check()?;
                Ok(s)
            }
        }
    };
}
fields! {
    network:B32, rule:u32, champion:B32, release_slot:u64, release_ms:u64,
    anchor_height:u64, anchor_root:B32, policy:B32,
    trigger_slot:u64, trigger_epoch:u64, draw_epoch:u64, draw_day:u32,
    draw_root:B32, mix:B32, table:B32, authority:B32, seats:u16, threshold:u16, attempt:u32,
    // The first valid finalized list for each step. IDs bind the complete
    // record. Recompute both list digests, check slots, ordering, endorsements
    // and unmarked success independently before comparing these inputs.
    first_id:B32, first_digest:B32, second_id:B32, second_digest:B32,
    // dkg::Outcome::encode, exactly 98 bytes.
    group_key:B32, transcript:B32, floor:u16, round1s:B32,
    // One previously finalized CapabilityGrant to this type-2 key.
    key_id:B32, grant_id:B32, installed_ms:u64,
    // Zero sentinel only at genesis. No current relay ID, inclusion height
    // or signature bytes. New draw and prior authorities have separate roles.
    old_source:B32, old_height:u64, old_tx:u32, old_ordinal:u32,
    old_term:u32, old_revision:u32, old_key_id:B32, old_grant_id:B32, old_transcript:B32, old_authority:B32,
    term:u32, revision:u32, day:u32, root:B32, selected:B32,
    budget:B32, quote:B32, amount:u128, valid_from_ms:u64, expires_ms:u64,
}

impl Statement {
    fn check(&self) -> Result<(), u16> {
        if [
            self.network,
            self.champion,
            self.anchor_root,
            self.policy,
            self.draw_root,
            self.table,
            self.authority,
            self.first_id,
            self.first_digest,
            self.second_id,
            self.second_digest,
            self.group_key,
            self.transcript,
            self.round1s,
            self.key_id,
            self.grant_id,
            self.root,
            self.selected,
            self.budget,
            self.quote,
        ]
        .contains(&ZERO32)
            || !matches!(chain_tx::rules::joint_version(self.rule), 19 | 20)
            || self.anchor_height == 0
            || self.release_slot > self.trigger_slot
            || self.attempt != 0
            || self.trigger_epoch.checked_add(2) != Some(self.draw_epoch)
            || self.draw_epoch.checked_add(3).is_none()
            || self.draw_day > self.day
            || self.first_id == self.second_id
            || self.first_digest == self.second_digest
            || !(4..=130).contains(&self.seats)
            || self.threshold != self.seats * 2 / 3 + 1
            || self.floor < self.threshold
            || self.floor > self.seats
            || (self.threshold < self.seats && self.floor == self.threshold)
            || !is_enrollable_ed25519_key(&self.group_key)
            || self.key_id != key_id(2, &self.group_key)
            || !in_reach(self.release_ms, self.installed_ms, self.term)
            || self.installed_ms > self.valid_from_ms
            || self.valid_from_ms >= self.expires_ms
            || self.amount == 0
            || self.old_ordinal != 0
            || self.old_revision.checked_add(1) != Some(self.revision)
            || self.term.checked_add(1) != Some(self.revision)
        {
            return Err(BAD);
        }
        let end = term_start(self.release_ms, self.revision).ok_or(BAD)?;
        if self.expires_ms > end || term_of(self.release_ms, self.valid_from_ms) != Some(self.term) {
            return Err(BAD);
        }
        if self.term == 0 {
            if self.trigger_slot != self.release_slot
                || self.old_height != 0
                || self.old_tx != 0
                || self.old_term != 0
                || self.old_source != ZERO32
                || self.old_key_id != ZERO32
                || self.old_grant_id != ZERO32
                || self.old_transcript != ZERO32
                || self.old_authority != ZERO32
            {
                return Err(BAD);
            }
        } else if self.trigger_slot == self.release_slot
            || self.old_height == 0
            || self.old_height > self.anchor_height
            || self.old_term.checked_add(1) != Some(self.term)
            || self.old_source == ZERO32
            || self.old_grant_id == ZERO32
            || self.old_key_id == ZERO32
            || self.old_transcript == ZERO32
            || self.old_authority == ZERO32
            || self.old_key_id == self.key_id
            || self.old_grant_id == self.grant_id
            || self.old_transcript == self.transcript
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) fn source(&self) -> Result<B32, u16> {
        self.check()?;
        Ok(Abi::tagged("6529.ChampionTermEvidence.v1")
            .bytes32(&self.network)
            .uint(OP.into())
            .uint(V2.into())
            .bytes32(&keccak256(&self.encode()))
            .hash())
    }

    pub(crate) fn digest(&self, role: u8) -> Result<B32, u16> {
        if role != DRAW && !(role == PREVIOUS && self.term > 0) {
            return Err(BAD);
        }
        Ok(Abi::tagged("6529.ChampionTermEndorsement.v1").bytes32(&self.source()?).uint(role.into()).hash())
    }

    /// Only an independently derived expected value is meaningful. A parent
    /// authority reader must compare the latest installed record and prior
    /// accepted point, require ancestry, verify transcript and current rights,
    /// and keep the first receipt without charging any replay.
    pub(crate) fn compare(&self, expected: &Self, now: u64) -> Result<B32, u16> {
        if self != expected || now < self.valid_from_ms || now >= self.expires_ms {
            return Err(BAD);
        }
        self.source()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Proof {
    pub bits: Vec<u8>,
    pub aggregate: [u8; 96],
}

fn proof(r: &mut Reader<'_>, holders: usize) -> Result<Proof, u16> {
    if !(1..=128).contains(&holders) {
        return Err(BAD);
    }
    let bits = r.take(holders.div_ceil(8))?.to_vec();
    let aggregate: [u8; 96] = r.take(96)?.try_into().map_err(|_| MAL)?;
    if aggregate == [0; 96]
        || bits.iter().all(|x| *x == 0)
        || (!holders.is_multiple_of(8) && bits[bits.len() - 1] >> (holders % 8) != 0)
    {
        return Err(MAL);
    }
    Ok(Proof { bits, aggregate })
}

/// Shape-only lookup for the historical authority. Always follow with
/// decode using independently reopened holder counts and verify both roles.
pub(crate) fn prefix(raw: &[u8]) -> Result<Statement, u16> {
    let mut r = Reader::new(raw);
    let s = Statement::read(&mut r)?;
    let roles = if s.term == 0 { 1 } else { 2 };
    if !(roles * 97..=roles * 112).contains(&r.remaining()) {
        return Err(MAL);
    }
    Ok(s)
}

/// Both holder counts are external, from replayed historical draws. Keys
/// named once, in strictly increasing keyId order, LSB-first, no padding.
/// This is only the canonical form. Verify quorum and signatures separately.
pub(crate) fn decode(
    raw: &[u8],
    holders: usize,
    previous: Option<usize>,
) -> Result<(Statement, Proof, Option<Proof>), u16> {
    let mut r = Reader::new(raw);
    let s = Statement::read(&mut r)?;
    if holders > usize::from(s.seats) || previous.is_some() != (s.term > 0) {
        return Err(BAD);
    }
    let incoming = proof(&mut r, holders)?;
    let outgoing = previous.map(|n| proof(&mut r, n)).transpose()?;
    if r.remaining() != 0 {
        return Err(MAL);
    }
    Ok((s, incoming, outgoing))
}

const LIMIT: usize = 64;
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Member {
    pub validator: B32,
    pub account: B32,
    pub operator: B32,
    pub weight: u64,
}

/// Hash the bounded, ordered projection. The state reader must also check
/// the full raw list, identities, exclusions, aliases and total <= X.
pub(crate) fn selection(day: u32, term: u32, root: B32, seats: &[Member]) -> Result<B32, u16> {
    if root == ZERO32 || !(3..=LIMIT).contains(&seats.len()) {
        return Err(BAD);
    }
    let mut words = Vec::with_capacity(seats.len());
    let mut last = ZERO32;
    let mut total = 0u64;
    for (i, s) in seats.iter().enumerate() {
        if s.validator <= last
            || s.account == ZERO32
            || s.operator == ZERO32
            || s.weight == 0
            || seats[..i].iter().any(|a| a.account == s.account || a.operator == s.operator)
        {
            return Err(BAD);
        }
        total = total.checked_add(s.weight).ok_or(BAD)?;
        last = s.validator;
        words.push(
            Abi::tagged("6529.ChampionCommitteeSeat.v1")
                .bytes32(&s.validator)
                .bytes32(&s.account)
                .bytes32(&s.operator)
                .uint(s.weight.into())
                .hash(),
        );
    }
    Ok(Abi::tagged("6529.ChampionCommitteeSelection.v1")
        .uint(day.into())
        .uint(term.into())
        .bytes32(&root)
        .uint(seats.len() as u128)
        .hash_with_words(&words))
}

// The operation plan is signed separately from the term result.
// No relay address, inclusion point or self-referential source is signed.
// The ordinary body digest(s), voter policy, eligibility and spending rules
// must still be verified by their respective readers before execution.
use super::{budget::Charge, decisions::Action, Ballot};

fn charge_hash(c: &Charge) -> B32 {
    Abi::tagged("6529.ChampionActCharge.v1")
        .bytes32(&c.champion)
        .bytes32(&c.budget)
        .bytes32(&c.quote)
        .uint(c.op.into())
        .uint(c.term.into())
        .uint(c.revision.into())
        .bytes32(&c.subject)
        .uint(c.amount)
        .hash()
}

fn ballot_hash(b: &Ballot) -> Result<B32, u16> {
    if b.candidates.len() > 8 || b.voters.len() > 64 || b.recused.len() > b.voters.len() {
        return Err(BAD);
    }
    let voters: Vec<_> =
        b.voters.iter().map(|(v, w)| Abi::tagged("6529.ChampionActVoter.v1").bytes32(v).uint(*w).hash()).collect();
    Ok(Abi::tagged("6529.ChampionActBallot.v1")
        .bytes32(&b.champion)
        .bytes32(&b.digest)
        .uint(b.opens.into())
        .uint(b.closes.into())
        .uint(b.expires.into())
        .uint(b.mode.into())
        .uint(b.quorum_bps.into())
        .bytes32(&Abi::tagged("6529.ChampionActCandidates.v1").hash_with_words(&b.candidates))
        .bytes32(&Abi::tagged("6529.ChampionActVoters.v1").hash_with_words(&voters))
        .bytes32(&Abi::tagged("6529.ChampionActRecusals.v1").hash_with_words(&b.recused))
        .hash())
}

pub(crate) fn action_source(rule: u32, action: &Action, ballot: Option<&Ballot>) -> Result<B32, u16> {
    let r = &action.request;
    let at = r.authority_at;
    if !matches!(chain_tx::rules::joint_version(rule), 19 | 20)
        || !(1..=8).contains(&action.payments.len())
        || at.height == 0
        || at.ordinal != 0
        || r.term.checked_add(1) != Some(r.revision)
        || [r.network, r.champion, r.digest, r.committee_source, r.roster_root].contains(&ZERO32)
    {
        return Err(BAD);
    }
    let payments: Vec<_> = action
        .payments
        .iter()
        .map(|p| {
            Abi::tagged("6529.ChampionActPayment.v1").bytes32(&p.recipient).uint(p.amount).uint(p.mandate.into()).hash()
        })
        .collect();
    let snapshot = ballot.map(ballot_hash).transpose()?.unwrap_or(ZERO32);
    Ok(Abi::tagged("6529.ChampionActDecision.v1")
        .bytes32(&r.network)
        .uint(rule.into())
        .uint(0x1103)
        .uint(V2.into())
        .bytes32(&r.champion)
        .bytes32(&r.digest)
        .uint(r.version.into())
        .uint(at.height.into())
        .uint(at.transaction.into())
        .uint(at.ordinal.into())
        .bytes32(&r.committee_source)
        .uint(r.term.into())
        .uint(r.revision.into())
        .bytes32(&r.roster_root)
        .uint(r.wake.into())
        .uint(r.index.into())
        .bytes32(&r.leaf)
        .bytes32(&r.runner)
        .bytes32(&r.auditor)
        .uint(r.expires.into())
        .bytes32(&action.asset)
        .bytes32(&charge_hash(&action.charge))
        .bytes32(&charge_hash(&action.hold))
        .uint(u8::from(ballot.is_some()).into())
        .bytes32(&snapshot)
        .hash_with_words(&payments))
}

pub(crate) fn action_digest(rule: u32, action: &Action, ballot: Option<&Ballot>) -> Result<B32, u16> {
    let source = action_source(rule, action, ballot)?;
    if source == ZERO32 || source != action.request.source {
        return Err(BAD);
    }
    Ok(Abi::tagged("6529.ChampionActEndorsement.v1").bytes32(&source).hash())
}

#[cfg(test)]
#[path = "p61_vectors.rs"]
pub(crate) mod vectors;
