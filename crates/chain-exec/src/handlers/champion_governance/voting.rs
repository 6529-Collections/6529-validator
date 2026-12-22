//! The act's author fixes the offered choices. Its authorized opener
//! takes the electorate from the charter or the last weight snapshot.
//! No voter can change that snapshot or submit a new action.
use super::{invariant, read, require, write, Cx, Fail, KeyBuilder, StateView, StateWrite, B32, ZERO32};
use crate::signer::Signer;
use chain_tx::{
    champion_governance as wire, codes,
    hash::address_word,
    schema::{Reader, Value},
};

const PENDING: u16 = 0xe161;
const CAST: u16 = 0xe162;
const MAX_VOTERS: usize = 64;
const VETO: u8 = 1;
const APPROVE: u8 = 2;
const WEIGHTED: u8 = 3;

#[derive(Clone, Debug)]
pub struct Ballot {
    pub champion: B32,
    pub digest: B32,
    pub opens: u64,
    pub closes: u64,
    pub expires: u64,
    pub mode: u8,
    pub quorum_bps: u16,
    pub candidates: Vec<B32>,
    pub voters: Vec<(B32, u128)>,
    pub recused: Vec<B32>,
}

struct Snapshot {
    ballot: Ballot,
    sums: [u128; 8],
    total: u128,
}
fn key(id: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(id).build()
}
fn voted(id: &B32, who: &B32) -> Vec<u8> {
    KeyBuilder::new(CAST).b32(id).b32(who).build()
}
impl Ballot {
    fn size(&self) -> usize {
        if self.mode == WEIGHTED {
            self.candidates.len()
        } else {
            2
        }
    }
    fn validate(&self) -> Result<u128, Fail> {
        require(
            self.champion != ZERO32
                && self.digest != ZERO32
                && self.opens < self.closes
                && self.closes < self.expires
                && (1..=10_000).contains(&self.quorum_bps),
            codes::FIELD_RULE,
        )?;
        match self.mode {
            APPROVE | VETO => require(self.candidates.is_empty(), codes::FIELD_RULE)?,
            WEIGHTED => require(
                (1..=8).contains(&self.candidates.len())
                    && self
                        .candidates
                        .iter()
                        .enumerate()
                        .all(|(i, x)| *x != ZERO32 && !self.candidates[..i].contains(x)),
                codes::FIELD_RULE,
            )?,
            _ => return Err(Fail::field(codes::FIELD_RULE, 0)),
        }
        require(
            self.voters.len() <= MAX_VOTERS
                && self.recused.len() <= self.voters.len()
                && self.voters.windows(2).all(|v| v[0].0 < v[1].0)
                && self.recused.windows(2).all(|v| v[0] < v[1])
                && self.recused.iter().all(|v| self.voters.binary_search_by_key(v, |p| p.0).is_ok()),
            codes::FIELD_RULE,
        )?;
        let mut total = 0u128;
        for (voter, w) in &self.voters {
            require(*voter != ZERO32 && *w > 0, codes::FIELD_RULE)?;
            if self.recused.binary_search(voter).is_err() {
                total = total.checked_add(*w).ok_or(Fail::field(codes::LIMIT, 0))?;
            }
        }
        require(total != 0, codes::FIELD_RULE)?;
        Ok(total)
    }
}
impl Snapshot {
    fn store(&self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let b = &self.ballot;
        let mut raw = b.champion.to_vec();
        for t in [b.opens, b.closes, b.expires] {
            raw.extend(t.to_be_bytes());
        }
        raw.push(b.mode);
        raw.extend(b.quorum_bps.to_be_bytes());
        raw.push(b.candidates.len() as u8);
        for c in &b.candidates {
            raw.extend(c);
        }
        raw.push(b.voters.len() as u8);
        for (who, w) in &b.voters {
            raw.extend(who);
            raw.extend(w.to_be_bytes());
            raw.push(u8::from(b.recused.binary_search(who).is_ok()));
        }
        for sum in self.sums {
            raw.extend(sum.to_be_bytes());
        }
        write(s, &key(&b.digest), &raw)
    }

    fn decode(digest: B32, raw: &[u8]) -> Result<Self, ()> {
        let mut r = Reader::new(raw);
        let mut b = Ballot {
            champion: r.b32().map_err(|_| ())?,
            digest,
            opens: r.u64().map_err(|_| ())?,
            closes: r.u64().map_err(|_| ())?,
            expires: r.u64().map_err(|_| ())?,
            mode: r.u8().map_err(|_| ())?,
            quorum_bps: r.u16().map_err(|_| ())?,
            candidates: vec![],
            voters: vec![],
            recused: vec![],
        };
        let n = r.u8().map_err(|_| ())?;
        if n > 8 {
            return Err(());
        }
        for _ in 0..n {
            b.candidates.push(r.b32().map_err(|_| ())?)
        }
        let count = r.u8().map_err(|_| ())? as usize;
        if count > MAX_VOTERS {
            return Err(());
        }
        for _ in 0..count {
            let who = r.b32().map_err(|_| ())?;
            b.voters.push((who, r.u128().map_err(|_| ())?));
            match r.u8().map_err(|_| ())? {
                0 => {}
                1 => b.recused.push(who),
                _ => return Err(()),
            }
        }
        let mut sums = [0u128; 8];
        for x in &mut sums {
            *x = r.u128().map_err(|_| ())?;
        }
        let total = b.validate().map_err(|_| ())?;
        if r.remaining() != 0
            || sums[b.size()..].iter().any(|&x| x != 0)
            || sums.iter().try_fold(0u128, |acc, x| acc.checked_add(*x)).ok_or(())? > total
        {
            return Err(());
        }
        Ok(Self { ballot: b, sums, total })
    }
    fn load(s: &dyn StateView, digest: &B32) -> Result<Option<Self>, Fail> {
        read(s, &key(digest))?.map(|raw| Self::decode(*digest, &raw).map_err(|_| invariant())).transpose()
    }
    fn result(&self) -> Option<B32> {
        let b = &self.ballot;
        // Ceiling without a product wider than u128.
        let q = u128::from(b.quorum_bps);
        let quorum = self.total / 10_000 * q + (self.total % 10_000 * q).div_ceil(10_000);
        let [yes, no, ..] = self.sums;
        match b.mode {
            VETO => (no < quorum || no <= yes).then_some(b.digest),
            APPROVE => (yes >= quorum && yes > no).then_some(b.digest),
            _ => {
                let mut best = 0;
                if self.sums.iter().sum::<u128>() >= quorum {
                    // Keep the runner's order on an equal score.
                    for i in 1..b.size() {
                        if self.sums[i] > self.sums[best] {
                            best = i
                        }
                    }
                }
                Some(b.candidates[best])
            }
        }
    }
}

/// Only the authorized lifecycle handler calls this. Ballots never come
/// from a vote body. A digest must include the champion and act version.
pub fn open_vote(s: &mut dyn StateWrite, proposal: &Ballot) -> Result<(), Fail> {
    let total = proposal.validate()?;
    require(read(s, &key(&proposal.digest))?.is_none(), codes::ALREADY_EXISTS)?;
    Snapshot { ballot: proposal.clone(), sums: [0; 8], total }.store(s)
}

pub fn winner(s: &dyn StateWrite, id: &B32, digest: &B32, now: u64) -> Result<Option<B32>, Fail> {
    let Some(v) = Snapshot::load(s, digest)? else { return Ok(None) };
    let b = &v.ballot;
    if b.champion != *id || now < b.closes || now >= b.expires {
        return Ok(None);
    }
    Ok(v.result())
}
pub fn approved(s: &dyn StateWrite, id: &B32, digest: &B32, now: u64) -> Result<bool, Fail> {
    Ok(winner(s, id, digest, now)? == Some(*digest))
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    wire::check(code, body, cx.header, &cx.params.rules)?;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)) };
    require(cx.header.key_id == address_word(address), codes::KEY_NOT_BOUND)?;
    if code == wire::finding::CODE {
        return super::findings::run(s, cx, &wire::finding::parse(body)?);
    }
    if code == wire::RESHARE {
        return super::committee::endorse(s, cx, &wire::reshare(body)?);
    }
    let (digest, choice) = wire::vote(body)?;
    let who = cx.header.principal;
    let now = cx.block.time_ms;
    let mut v = Snapshot::load(s, &digest)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    let b = &v.ballot;
    require(b.opens <= now && now < b.closes, 0x3120)?;
    let i = b.voters.binary_search_by_key(&who, |p| p.0).map_err(|_| Fail::field(0x311f, 0))?;
    require(b.recused.binary_search(&who).is_err(), 0x310a)?;
    require(usize::from(choice) <= b.size(), codes::VOTE_OUT_OF_RANGE)?;
    let k = voted(&digest, &who);
    require(read(s, &k)?.is_none(), codes::ALREADY_EXISTS)?;
    let at = usize::from(choice) - 1;
    v.sums[at] = v.sums[at].checked_add(b.voters[i].1).filter(|&sum| sum <= v.total).ok_or_else(invariant)?;
    write(s, &k, &[choice])?;
    v.store(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::{code_of, cx, wallet, wallet_header, BLOCK, P},
        params::Params,
    };
    use chain_state::State;
    use chain_tx::rules::Rules;
    const D: B32 = [1; 32];
    const C: B32 = [2; 32];
    const R: B32 = [3; 32];
    const V: B32 = [4; 32];
    fn ballot(mode: u8) -> Ballot {
        Ballot {
            champion: C,
            digest: D,
            opens: BLOCK.time_ms,
            closes: BLOCK.time_ms + 1,
            expires: BLOCK.time_ms + 5,
            mode,
            quorum_bps: 5000,
            candidates: vec![],
            voters: vec![(R, 100), (V, 3), (P, 4)],
            recused: vec![R],
        }
    }
    fn cast(s: &mut State, who: B32, choice: u8) -> Result<(), Fail> {
        let mut h = wallet_header();
        h.rule_version = 19;
        h.fee_mode = 3;
        h.principal = who;
        let params = Params::new(Rules::rule19_preview([5; 32]));
        run(
            s,
            &cx(&h, &wallet(), &params),
            wire::VOTE,
            &Value::Struct(vec![Value::b32(&D), Value::Uint(choice.into())]),
        )
    }
    #[test]
    fn authorizations_and_one_vote() {
        let mut s = State::new();
        let b = ballot(APPROVE);
        open_vote(&mut s, &b).unwrap();
        assert_eq!(code_of(open_vote(&mut s, &b)), codes::ALREADY_EXISTS);
        assert_eq!(code_of(cast(&mut s, R, 1)), 0x310a);
        assert_eq!(code_of(cast(&mut s, [8; 32], 1)), 0x311f);
        assert_eq!(code_of(cast(&mut s, V, 3)), codes::VOTE_OUT_OF_RANGE);
        cast(&mut s, P, 1).unwrap();
        assert_eq!(s.get(&voted(&D, &P)).unwrap().unwrap(), [0xe1, 0x62, 0, 1, 1]);
        assert_eq!(code_of(cast(&mut s, P, 2)), codes::ALREADY_EXISTS);
        cast(&mut s, V, 2).unwrap();
        assert!(!approved(&s, &C, &D, b.opens).unwrap());
        assert!(approved(&s, &C, &D, b.closes).unwrap());
        assert!(!approved(&s, &R, &D, b.closes).unwrap());
        assert!(!approved(&s, &C, &D, b.expires).unwrap());
    }
    #[test]
    fn veto_quorum_ties_and_rank() {
        let mut s = State::new();
        let mut b = ballot(VETO);
        open_vote(&mut s, &b).unwrap();
        cast(&mut s, V, 2).unwrap();
        assert!(approved(&s, &C, &D, b.closes).unwrap());
        cast(&mut s, P, 2).unwrap();
        assert!(!approved(&s, &C, &D, b.closes).unwrap());
        let mut s = State::new();
        b.mode = WEIGHTED;
        b.candidates = vec![[8; 32], [9; 32]];
        b.voters[1].1 = 4;
        b.quorum_bps = 8000;
        open_vote(&mut s, &b).unwrap();
        cast(&mut s, V, 2).unwrap();
        assert_eq!(winner(&s, &C, &D, b.closes).unwrap(), Some([8; 32]));
        cast(&mut s, P, 1).unwrap();
        assert_eq!(winner(&s, &C, &D, b.closes).unwrap(), Some([8; 32]));
        let mut s = State::new();
        open_vote(&mut s, &b).unwrap();
        cast(&mut s, V, 2).unwrap();
        cast(&mut s, P, 2).unwrap();
        assert_eq!(winner(&s, &C, &D, b.closes).unwrap(), Some([9; 32]));
    }
    #[test]
    fn boundaries_corruption_and_maximum_snapshot() {
        let mut b = ballot(APPROVE);
        b.closes = b.opens;
        b.opens -= 1;
        let mut s = State::new();
        open_vote(&mut s, &b).unwrap();
        assert_eq!(code_of(cast(&mut s, P, 1)), 0x3120);
        let mut b = ballot(WEIGHTED);
        b.candidates = (1..=8).map(|i| [i; 32]).collect();
        b.voters = (1..=64).map(|i| ([i; 32], 1)).collect();
        let mut s = State::new();
        open_vote(&mut s, &b).unwrap();
        let raw = s.get(&key(&D)).unwrap().unwrap();
        assert_eq!(raw.len(), 3585);
        s.set(&key(&D), raw[..raw.len() - 1].to_vec()).unwrap();
        assert!(matches!(cast(&mut s, V, 1), Err(Fail::Stop(_))));
        b.voters.push(([65; 32], 1));
        assert!(open_vote(&mut State::new(), &b).is_err());
        let mut b = ballot(APPROVE);
        b.voters[1].1 = u128::MAX;
        assert_eq!(code_of(open_vote(&mut State::new(), &b)), codes::LIMIT);
        b.voters = vec![(P, u128::MAX)];
        b.recused.clear();
        b.quorum_bps = 10_000;
        let mut s = State::new();
        open_vote(&mut s, &b).unwrap();
        cast(&mut s, P, 1).unwrap();
        assert!(approved(&s, &C, &D, b.closes).unwrap());
    }
}
