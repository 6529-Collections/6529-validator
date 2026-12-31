//! Committee attestations for the bounded rehearsal. A public term key
//! already granted by the champion needs independent roster approval.
//! An attestation binds a public commitments root. The validator handles
//! no shares and makes no claim that a key ceremony succeeded.
use super::{frozen, invariant, network, read, require, write, Cx, Fail, KeyBuilder, StateWrite, B32, DAY, ZERO32};
use crate::{
    handlers::champion_lifecycle::active_role,
    signer::Signer,
    typed::{self, Capability, ChampionRelease, ChampionTermKey, Principal, Roster},
};
use chain_state::{keys, records};
use chain_tx::{
    champion_governance::Reshare, champion_keys as ck, codes, hash::keccak256_parts, ops::GRANTEE_KEY, schema::Reader,
};

const COMMITTEE: u16 = 0xe163;
const TALLY: u16 = 0xe164;
const MEMBER_VOTE: u16 = 0xe165;
const MAX: usize = 64;
const ACT: u16 = 0x1103;

#[derive(Debug, PartialEq)]
struct Committee {
    term: u32,
    revision: u32,
    day: u32,
    key: B32,
    commitments: B32,
    members: Vec<B32>,
}
impl Committee {
    fn threshold(&self) -> usize {
        self.members.len() / 2 + 1
    }
    fn key(id: &B32) -> Vec<u8> {
        KeyBuilder::new(COMMITTEE).b32(id).build()
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = self.term.to_be_bytes().to_vec();
        v.extend(self.revision.to_be_bytes());
        v.extend(self.day.to_be_bytes());
        v.extend(self.key);
        v.extend(self.commitments);
        v.push(self.members.len() as u8);
        for p in &self.members {
            v.extend(p)
        }
        v
    }
    fn decode(raw: &[u8]) -> Result<Self, u16> {
        let mut r = Reader::new(raw);
        let mut c = Self {
            term: r.u32()?,
            revision: r.u32()?,
            day: r.u32()?,
            key: r.b32()?,
            commitments: r.b32()?,
            members: vec![],
        };
        let n = usize::from(r.u8()?);
        if !(3..=MAX).contains(&n)
            || c.key == ZERO32
            || c.commitments == ZERO32
            || c.revision == 0
            || r.remaining() != 32 * n
        {
            return Err(codes::MALFORMED);
        }
        for _ in 0..n {
            let p = r.b32()?;
            if p == ZERO32 || c.members.last().is_some_and(|x| *x >= p) {
                return Err(codes::MALFORMED);
            }
            c.members.push(p)
        }
        Ok(c)
    }
    fn load(s: &dyn StateWrite, id: &B32) -> Result<Option<Self>, Fail> {
        read(s, &Self::key(id))?.map(|raw| Self::decode(&raw).map_err(|_| invariant())).transpose()
    }
    fn check_after(&self, old: &Self) -> Result<(), Fail> {
        require(
            self.revision.checked_sub(1) == Some(old.revision)
                && self.day >= old.day
                && self.key == old.key
                && self.commitments != old.commitments,
            codes::FIELD_RULE,
        )?;
        let retained = old.members.iter().filter(|p| self.members.binary_search(p).is_ok()).count();
        let same_term = self.term == old.term;
        // A refill requires a departure and more than the threshold left.
        // An ordinary term change requires at least the old threshold.
        require(
            if same_term {
                retained < old.members.len() && retained > old.threshold()
            } else {
                self.term.checked_sub(1) == Some(old.term) && retained >= old.threshold()
            },
            codes::TERM_CLOSED,
        )
    }
}

fn active_key(s: &dyn StateWrite, id: &B32, now: u64, term: u32, key: &B32) -> Result<B32, Fail> {
    let p = typed::get::<Principal, _>(s, &keys::principal(id))?;
    require(p.is_champion() && p.status == Principal::ACTIVE, codes::TARGET_INACTIVE)?;
    let k = keys::champion_release(id);
    require(records::exists(s, &k)?, codes::NOT_RELEASED)?;
    let t = typed::get::<ChampionRelease, _>(s, &k)?.time_ms;
    require(ck::term_of(t, now) == Some(term), codes::TERM_CLOSED)?;
    let tk = typed::get::<ChampionTermKey, _>(s, &keys::champion_term_key(id, term))?;
    require(tk.key_id == *key && tk.grant_id != ZERO32 && tk.time_ms <= now, codes::GRANT_INACTIVE)?;
    let grant = typed::get::<Capability, _>(s, &keys::capability(&tk.grant_id))?;
    require(
        grant.grantor == *id && grant.grantee_kind == GRANTEE_KEY && grant.grantee == *key && grant.live_at(now),
        codes::GRANT_INACTIVE,
    )?;
    require(grant.ops == [ACT], codes::OP_NOT_GRANTED)?;
    Ok(tk.grant_id)
}

/// The all-active option is bounded here. A larger roster needs the
/// separately specified draw. Refuse duplicate owners rather than letting
/// a second validator key silently count as a second committee vote.
fn members(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32, day: u32) -> Result<Vec<B32>, Fail> {
    require(cx.block.cycle_day() == Some(day), codes::LIST_SENDER)?;
    let n = typed::get::<Roster, _>(s, &keys::roster(day))?.keys;
    require(n > 0 && n <= MAX as u32, codes::LIMIT)?;
    if cx.rosters.len(day)? != n {
        return Err(invariant());
    }
    let mut list = Vec::new();
    for i in 0..n {
        let entry = cx.rosters.entry(day, i)?;
        if !entry.active {
            continue;
        }
        let p = network::owner(s, &entry.account)?;
        if p == *id
            || active_role(s, id, &p, 0x110a, u64::from(day))?
            || active_role(s, id, &p, 0x110b, u64::from(day))?
        {
            continue;
        }
        require(
            p != ZERO32 && typed::get::<Principal, _>(s, &keys::principal(&p))?.status == Principal::ACTIVE,
            codes::LIST_SENDER,
        )?;
        list.push(p)
    }
    list.sort_unstable();
    require(list.len() >= 3 && list.windows(2).all(|w| w[0] != w[1]), codes::LIST_SENDER)?;
    Ok(list)
}

pub(super) fn endorse(s: &mut dyn StateWrite, cx: &Cx<'_>, req: &Reshare) -> Result<(), Fail> {
    let id = &req.champion;
    active_key(s, id, cx.block.time_ms, req.term, &req.key)?;
    let set = members(s, cx, id, req.day)?;
    let who = &cx.header.principal;
    require(set.binary_search(who).is_ok(), codes::LIST_SENDER)?;
    let next = Committee {
        term: req.term,
        revision: req.revision,
        day: req.day,
        key: req.key,
        commitments: req.commitments,
        members: set,
    };
    if let Some(old) = Committee::load(s, id)? {
        next.check_after(&old)?
    } else {
        require(next.term == 0 && next.revision == 1, codes::TERM_CLOSED)?
    }
    let vote = KeyBuilder::new(MEMBER_VOTE).b32(id).u32(req.term).u32(req.revision).u32(req.day).b32(who).build();
    require(read(s, &vote)?.is_none(), codes::ALREADY_EXISTS)?;
    let bytes = next.encode();
    let digest = keccak256_parts(&[b"6529/champion/reshare/v1", &cx.params.rules.network_id, id, &bytes]);
    let tally = KeyBuilder::new(TALLY).b32(&digest).build();
    let n = match read(s, &tally)? {
        None => 1,
        Some(v) if v.len() == 1 && v[0] > 0 && usize::from(v[0]) < next.threshold() => v[0] + 1,
        Some(_) => return Err(invariant()),
    };
    write(s, &vote, &digest)?;
    write(s, &tally, &[n])?;
    if usize::from(n) == next.threshold() {
        write(s, &Committee::key(id), &bytes)?;
    }
    Ok(())
}

/// The caller derives the act digest from the signed body, checks the
/// lifecycle nonce and records that digest on execution. This checks
/// that the session which signed it still represents this term's key.
pub fn verify_committee(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    digest: &B32,
    runner: &B32,
    auditor: &B32,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    require(
        matches!(cx.params.rules.joint_version(), 19 | 20)
            && cx.header.rule_version == cx.params.rules.version
            && cx.params.network()
            && cx.params.rules.champion_keys(),
        codes::UNKNOWN_VERSION,
    )?;
    require(*digest != ZERO32 && *runner != ZERO32 && *auditor != ZERO32 && runner != auditor, codes::FIELD_RULE)?;
    let Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    require(
        cx.header.principal == *id
            && cx.header.key_type == 2
            && cx.header.key_id == *key_id
            && cx.header.auth_ref == *grant_id
            && grant.grantee == *key_id
            && grant.grantor == *id
            && grant.live_at(now)
            && grant.ops == [ACT],
        codes::GRANT_INACTIVE,
    )?;
    require(!frozen(s, id, now)?, 0x3108)?;
    let c = Committee::load(s, id)?.ok_or(Fail::field(codes::NOT_RELEASED, 0))?;
    require(c.key == *key_id && active_key(s, id, now, c.term, key_id)? == *grant_id, codes::GRANT_INACTIVE)?;
    require(!c.members.contains(runner) && !c.members.contains(auditor), 0x310a)?;
    let current = members(s, cx, id, (now / DAY).try_into().map_err(|_| invariant())?)?;
    require(c.members.iter().all(|v| current.binary_search(v).is_ok()), codes::TERM_CLOSED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        consensus::{RosterEntry, RosterLists},
        error::ExecError,
        handlers::testkit::{
            code_of, cx, live_grant, principal, session, session_header, wallet_header, BLOCK, GRANT, KEY, P,
        },
        params::Params,
    };
    use chain_state::State;
    use chain_tx::{champion_governance::RESHARE, rules::Rules, schema::Value};
    struct Seats(Vec<B32>);
    impl RosterLists for Seats {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }
        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            Ok(RosterEntry {
                key_id: [i as u8 + 1; 32],
                pubkey: [6; 48],
                weight: 1,
                first: false,
                active: true,
                account: self.0[i as usize],
            })
        }
    }
    fn setup() -> (State, Params, Seats, Capability) {
        let p = Params::new(ck::opened(Rules::rule19_preview([7; 32])));
        let mut s = State::new();
        let seats = Seats((1..=5).map(|i| [i; 32]).collect());
        for v in &seats.0 {
            typed::put(&mut s, &keys::principal(v), &principal()).unwrap();
        }
        let mut c = principal();
        c.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
        typed::put(&mut s, &keys::principal(&P), &c).unwrap();
        typed::put(
            &mut s,
            &keys::roster(BLOCK.cycle_day().unwrap()),
            &Roster { keys: 5, roster_root: [8; 32], ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::champion_release(&P), &ChampionRelease { time_ms: BLOCK.time_ms - 1, slot: 1 })
            .unwrap();
        typed::put(
            &mut s,
            &keys::champion_term_key(&P, 0),
            &ChampionTermKey { time_ms: BLOCK.time_ms, key_id: KEY, grant_id: GRANT },
        )
        .unwrap();
        let mut g = live_grant();
        g.ops = vec![ACT];
        typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        (s, p, seats, g)
    }
    fn attest(s: &mut State, p: &Params, seats: &Seats, n: u8, root: u8) -> Result<(), Fail> {
        let mut h = wallet_header();
        h.rule_version = 19;
        h.fee_mode = 3;
        h.principal = [n; 32];
        h.key_id = chain_tx::hash::address_word(&[n; 20]);
        let who = Signer::Wallet { address: [n; 20] };
        let context = Cx { rosters: seats, ..cx(&h, &who, p) };
        let v = Value::Struct(vec![
            Value::b32(&P),
            Value::Uint(0),
            Value::Uint(1),
            Value::Uint(BLOCK.cycle_day().unwrap().into()),
            Value::b32(&KEY),
            Value::b32(&[root; 32]),
        ]);
        super::super::run(s, &context, RESHARE, &v)
    }
    #[test]
    fn signed_committee_and_ballot_replay() {
        use super::super::{approved, open_vote, Ballot};
        use crate::{
            fees::{BlockFees, FeeRules, FeeStep},
            money,
            tdh::HeldLists,
            tx,
            typed::{AddressBinding, BoundAt},
            EntryOrdinal, Env, TxOutcome,
        };
        use chain_state::keys::HolderKind;
        use chain_tx::{champion_governance::VOTE, envelope::SignedTx, header::TxHeader, sig::Native, testing::Wallet};

        use chain_tx::ops::{
            code::{CHAMPION_LIST, CHAMPION_RELEASE},
            Op,
        };
        let (mut s, _, _, _) = setup();
        let seats = Seats((1..=MAX as u8).map(|i| [i; 32]).collect());
        let day = BLOCK.cycle_day().unwrap();
        let count = MAX as u32;
        typed::put(&mut s, &keys::roster(day), &Roster { keys: count, roster_root: [8; 32], ..Default::default() })
            .unwrap();
        let import = typed::IdentityImport {
            file_hash: [1; 32],
            count: count.into(),
            next: count.into(),
            start_ms: 0,
            done_height: 2,
        };
        typed::put(&mut s, &keys::identity_import(), &import).unwrap();
        let params = Params::lone(Rules::rule19_devnet([7; 32]));
        let r = &params.rules;
        let env = Env { block: BLOCK, params: &params, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
        let fees = BlockFees {
            fee_rules: &FeeRules::v1(),
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let voters: Vec<_> = seats
            .0
            .iter()
            .map(|id| {
                let w = Wallet::from_seed(id);
                let anchor = w.address();
                let p = Principal { kind: 1, status: Principal::ACTIVE, wallets: 1, anchor, ..Default::default() };
                typed::put(&mut s, &keys::principal(id), &p).unwrap();
                typed::put(&mut s, &keys::bound_at(id, 0), &BoundAt { address: anchor }).unwrap();
                let bind = AddressBinding { principal_id: *id, via: 1, ..Default::default() };
                typed::put(&mut s, &keys::address_binding(&anchor), &bind).unwrap();
                crate::champions::prove(&mut s, &anchor).unwrap();
                money::credit(
                    &mut s,
                    HolderKind::Address,
                    &w.key_id(),
                    &r.currency_asset,
                    1_000_000_000_000_000_000_000,
                )
                .unwrap();
                w
            })
            .collect();
        let roster = Seats(voters.iter().map(Wallet::key_id).collect());
        let other = [0xfe; 32];
        typed::put(&mut s, &keys::champion(&other), &typed::Champion { founder: seats.0[4], ..Default::default() })
            .unwrap();
        let digest = [0xcd; 32];
        let ballot = Ballot {
            champion: P,
            digest,
            opens: BLOCK.time_ms,
            closes: BLOCK.time_ms + 1,
            expires: BLOCK.time_ms + 2,
            mode: 2,
            quorum_bps: 10000,
            candidates: vec![],
            voters: vec![(seats.0[0], 1)],
            recused: vec![],
        };
        open_vote(&mut s, &ballot).unwrap();
        let execute = |s: &mut State, i: usize, nonce, op_type, expected| {
            let wallet = &voters[i];
            let body = match op_type {
                RESHARE => Value::Struct(vec![
                    Value::b32(&P),
                    Value::Uint(0),
                    Value::Uint(1),
                    Value::Uint(BLOCK.cycle_day().unwrap().into()),
                    Value::b32(&KEY),
                    Value::b32(&[9; 32]),
                ]),
                VOTE => Value::Struct(vec![Value::b32(&digest), Value::Uint(1)]),
                CHAMPION_RELEASE => Op::ChampionRelease(ck::ChampionRelease { champion: other }).to_value(),
                // Only the sender and wire shape are tested. The list's opaque
                // endorsement is not a proof of key generation.
                CHAMPION_LIST => Op::ChampionList(Box::new(ck::ChampionList {
                    champion: other,
                    sender_day: day,
                    sender_index: 4,
                    seat_table: [4; 32],
                    step: 1,
                    seats: vec![1],
                    out: vec![0],
                    endorsers: vec![1],
                    signature: vec![1; 96],
                    ..Default::default()
                }))
                .to_value(),
                _ => unreachable!(),
            };
            let mut t = SignedTx {
                network_id: r.network_id,
                header: TxHeader {
                    rule_version: r.version,
                    principal: seats.0[i],
                    key_type: 1,
                    key_id: wallet.key_id(),
                    nonce,
                    not_before: BLOCK.time_ms,
                    expires_at: BLOCK.time_ms + 60_000,
                    fee_mode: 3,
                    max_fee: 100_000_000_000_000_000_000,
                    max_work: r.max_tx_work,
                    tip_per_ru: 1_000_000_000,
                    ..Default::default()
                },
                op_type,
                op_version: 1,
                body,
                signatures: vec![],
            };
            t.signatures.push(wallet.entry(&t.tx_id().unwrap()));
            let bytes = t.encode().unwrap();
            assert!(SignedTx::decode_admitted(&bytes, &Rules::rule19_preview(r.network_id)).is_err());
            let (adm, signers) = tx::admit_signed_at(s, &bytes, r, &BLOCK, &Native).unwrap();
            let step = FeeStep::new(&fees, signers.fee_allowance, r);
            let outcome = tx::execute_charged_in(s, &env, &roster, &adm, &signers.cosigners, &[], &step).unwrap();
            let e = match outcome {
                TxOutcome::Executed(e) => e,
                TxOutcome::Inadmissible(reject) => panic!("{reject:?}"),
            };
            assert_eq!(e.code, expected);
            assert!(e.fee.is_some());
            assert_eq!(e.handler_bytes > 0, expected == 0);
            s.apply(&e.diff).unwrap();
            assert_eq!(crate::nonce::expected(s, &seats.0[i], &wallet.key_id(), 0).unwrap(), nonce + 1);
        };
        execute(&mut s, 4, 0, CHAMPION_RELEASE, 0);
        execute(&mut s, 4, 1, CHAMPION_RELEASE, codes::CHAMPION_RELEASED);
        execute(&mut s, 4, 2, CHAMPION_LIST, 0);
        execute(&mut s, 4, 3, CHAMPION_LIST, codes::LIST_SENT);
        execute(&mut s, 0, 0, RESHARE, 0);
        execute(&mut s, 0, 1, RESHARE, codes::ALREADY_EXISTS);
        for i in 1..MAX / 2 {
            execute(&mut s, i, if i == 4 { 4 } else { 0 }, RESHARE, 0);
        }
        assert!(Committee::load(&s, &P).unwrap().is_none());
        execute(&mut s, MAX / 2, 0, RESHARE, 0);
        assert_eq!(Committee::load(&s, &P).unwrap().unwrap().members, seats.0);
        execute(&mut s, 0, 2, VOTE, 0);
        execute(&mut s, 0, 3, VOTE, codes::ALREADY_EXISTS);
        assert!(!approved(&s, &P, &digest, ballot.opens).unwrap());
        assert!(approved(&s, &P, &digest, ballot.closes).unwrap());
        assert!(!approved(&s, &P, &digest, ballot.expires).unwrap());
    }

    #[test]
    fn threshold_split_votes_and_live_grant() {
        let (mut s, params, seats, mut grant) = setup();
        assert_eq!(code_of(attest(&mut s, &params, &seats, 7, 9)), codes::LIST_SENDER);
        attest(&mut s, &params, &seats, 1, 8).unwrap();
        assert_eq!(code_of(attest(&mut s, &params, &seats, 1, 9)), codes::ALREADY_EXISTS);
        for n in [2, 3] {
            attest(&mut s, &params, &seats, n, 9).unwrap();
        }
        assert!(Committee::load(&s, &P).unwrap().is_none());
        attest(&mut s, &params, &seats, 4, 9).unwrap();
        let c = Committee::load(&s, &P).unwrap().unwrap();
        assert_eq!(c.commitments, [9; 32]);
        let signer = session(grant.clone());
        let mut h = session_header();
        h.rule_version = 19;
        h.fee_mode = 3;
        let context = Cx { rosters: &seats, ..cx(&h, &signer, &params) };
        let check = |s: &State| verify_committee(s, &context, &P, &[10; 32], &[11; 32], &[12; 32]);
        check(&s).unwrap();
        assert_eq!(code_of(verify_committee(&s, &context, &P, &[10; 32], &[1; 32], &[12; 32])), 0x310a);
        grant.status = Capability::REVOKED;
        typed::put(&mut s, &keys::capability(&GRANT), &grant).unwrap();
        assert_eq!(code_of(check(&s)), codes::GRANT_INACTIVE);
    }
    #[test]
    fn hold_lost_threshold_and_reject_rekey() {
        let first = Committee {
            term: 0,
            revision: 1,
            day: 1,
            key: KEY,
            commitments: [6; 32],
            members: (1..=5).map(|i| [i; 32]).collect(),
        };
        let mut next = Committee {
            term: 0,
            revision: 2,
            day: 2,
            key: KEY,
            commitments: [7; 32],
            members: (2..=6).map(|i| [i; 32]).collect(),
        };
        next.check_after(&first).unwrap();
        next.members.remove(0);
        assert!(next.check_after(&first).is_err());
        next.term = 1;
        next.check_after(&first).unwrap();
        next.key = [5; 32];
        assert!(next.check_after(&first).is_err());
        next.key = KEY;
        next.members.pop();
        assert!(next.check_after(&first).is_ok());
        next.members.remove(0);
        assert!(next.check_after(&first).is_err());
        let (mut s, p, mut seats, _) = setup();
        seats.0[1] = seats.0[0];
        assert_eq!(code_of(attest(&mut s, &p, &seats, 1, 9)), codes::LIST_SENDER);
        let unopened = Params::new(Rules::rule19_preview([7; 32]));
        if !unopened.rules.champion_keys() {
            assert_eq!(code_of(attest(&mut s, &unopened, &seats, 1, 9)), codes::UNKNOWN_VERSION);
        }
    }
}
