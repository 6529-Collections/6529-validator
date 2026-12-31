//! Read only an earlier revision in this block's parent state.
use super::{previous, roster, Committee, Fail, B32};
use crate::{
    fees::AcceptedPosition,
    handlers::{champion_governance::frozen_read, Cx},
    typed::{self, Capability, ChampionRelease, ChampionTermKey, Principal, SessionKey},
};
use chain_state::{
    keys, records,
    state::{StateView, StateWrite},
};
use chain_tx::{champion_keys as ck, champion_lifecycle::ACT, codes, hash::ZERO32, ids, ops::GRANTEE_KEY};

#[cfg(test)]
pub(crate) fn immutable(
    position: &AcceptedPosition<'_>,
    champion: &B32,
    term: u32,
    revision: u32,
) -> Result<Option<(Committee, Vec<roster::Seat>)>, Fail> {
    let Some((record, seats)) = recorded(position, champion, term, revision)? else {
        return Ok(None);
    };
    if seats.is_empty() || record.bill.quote == ZERO32 || record.bill.budget == ZERO32 {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    Ok(Some((record, seats)))
}

/// A version-three appointment has a signed maximum and one original
/// draw. The committee codec checks its explicit version before this
/// read. A previous term's grant does not need to be live at renewal.
pub(crate) fn immutable_flex(
    position: &AcceptedPosition<'_>,
    champion: &B32,
    term: u32,
    revision: u32,
) -> Result<Option<Committee>, Fail> {
    let Some((record, seats)) = recorded(position, champion, term, revision)? else {
        return Ok(None);
    };
    if !seats.is_empty() || record.bill.quote != ZERO32 || record.bill.budget != ZERO32 || record.bill.amount == 0 {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    Ok(Some(record))
}

fn recorded(
    position: &AcceptedPosition<'_>,
    champion: &B32,
    term: u32,
    revision: u32,
) -> Result<Option<(Committee, Vec<roster::Seat>)>, Fail> {
    if *champion == ZERO32 || revision == 0 {
        return Ok(None);
    }
    let Some((record, seats)) = previous(position.parent_state, champion, revision)? else {
        return Ok(None);
    };
    if record.champion != *champion
        || record.network != position.network
        || record.revision != revision
        || record.term != term
        || record.at.height == 0
        || record.at.height >= position.height
        || record.at.ordinal != 0
        || record.source == ZERO32
        || !key_binding(&record)
        || record.authority == ZERO32
        || record.transcript == ZERO32
        || record.roster_root == ZERO32
        || record.commitments == ZERO32
    {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    Ok(Some((record, seats)))
}

fn key_binding(d: &Committee) -> bool {
    d.group_key != ZERO32 && d.key_id != ZERO32 && d.grant_id != ZERO32 && ids::key_id(2, &d.group_key) == d.key_id
}

/// Only an existing live key can be considered for approval. This does
/// not authenticate the committee, the key ceremony or an action.
pub(crate) fn immutable_key(position: &AcceptedPosition<'_>, d: &Committee) -> Result<(), Fail> {
    check_key(position.parent_state, position.network, position.height, position.time_ms, d)
}

/// Recheck at the actual call site. Earlier transactions can revoke
/// a key that was still live in the parent.
pub(crate) fn current_key(s: &dyn StateWrite, cx: &Cx<'_>, d: &Committee) -> Result<(), Fail> {
    check_key(s, cx.params.rules.network_id, cx.block.height, cx.block.time_ms, d)
}

/// Delayed settlement may only veto an already authorized action.
/// It cannot invent an inclusion position or approve a new key.
#[cfg(test)]
pub(crate) fn live_key(s: &dyn StateWrite, env: &crate::Env<'_>, d: &Committee) -> Result<(), Fail> {
    check_key(s, env.params.rules.network_id, env.block.height, env.block.time_ms, d)
}

pub(super) fn check_key<V: StateView + ?Sized>(
    s: &V,
    network: B32,
    height: u64,
    now: u64,
    d: &Committee,
) -> Result<(), Fail> {
    let id = &d.champion;
    if network == ZERO32 || network != d.network || *id == ZERO32 || !key_binding(d) {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    if frozen_read(s, id, now)? {
        return Err(Fail::field(0x3108, 1));
    }
    let p = typed::get::<Principal, _>(s, &keys::principal(id))?;
    if !p.is_champion() || p.status != Principal::ACTIVE {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    let release = keys::champion_release(id);
    if !records::exists(s, &release)? {
        return Err(Fail::field(codes::NOT_RELEASED, 1));
    }
    let start = typed::get::<ChampionRelease, _>(s, &release)?.time_ms;
    let tk = typed::get::<ChampionTermKey, _>(s, &keys::champion_term_key(id, d.term))?;
    if ck::term_of(start, now) != Some(d.term)
        || !ck::in_reach(start, tk.time_ms, d.term)
        || tk.time_ms > now
        || tk.key_id != d.key_id
        || tk.grant_id != d.grant_id
    {
        return Err(Fail::field(codes::TERM_CLOSED, 1));
    }
    let g = typed::get::<Capability, _>(s, &keys::capability(&d.grant_id))?;
    if g.grantor != *id
        || g.grantee != d.key_id
        || g.grantee_kind != GRANTEE_KEY
        || g.ops != [ACT]
        || !g.live_at(now)
        || ck::term_of(start, g.not_before) != Some(d.term)
        || g.created_height >= height
    {
        return Err(Fail::field(codes::GRANT_INACTIVE, 1));
    }
    let k = typed::get::<SessionKey, _>(s, &keys::session_key(id, &d.key_id))?;
    if k.status != SessionKey::ACTIVE
        || k.key_type != 2
        || k.grant_id != d.grant_id
        || k.public_key.as_slice() != d.group_key.as_slice()
        || k.added_height != g.created_height
        || k.revoked_height != 0
    {
        return Err(Fail::field(codes::KEY_REVOKED, 1));
    }
    Ok(())
}

#[cfg(test)]
mod term_tests {
    use super::super::{budget, Point};
    use super::*;
    use chain_state::{Overlay, State};

    const START: u64 = 1_800_000_000_000;
    const END: u64 = START + ck::CHAMPION_TERM_MS;

    // Typed records, not approval proofs. No secret keys or signing.
    fn fixture() -> (State, Committee, Capability, SessionKey) {
        let group_key = [223; 32];
        let champion = [40; 32];
        let d = Committee {
            network: [7; 32],
            champion,
            term: 0,
            revision: 1,
            day: 1,
            draw_seats: 4,
            floor: 4,
            threshold: 3,
            roster_root: [33; 32],
            group_key,
            key_id: ids::key_id(2, &group_key),
            grant_id: [224; 32],
            authority: [225; 32],
            transcript: [226; 32],
            commitments: [222; 32],
            source: [8; 32],
            at: Point { height: 11, transaction: 6, ordinal: 0 },
            bill: budget::Charge {
                champion,
                budget: [1; 32],
                quote: [2; 32],
                op: chain_tx::champion_governance::RESHARE,
                term: 0,
                revision: 1,
                subject: [8; 32],
                amount: 500,
            },
        };
        let mut s = State::new();
        let p = Principal {
            status: Principal::ACTIVE,
            kind: Principal::PERSON,
            flags: chain_tx::champions::PRINCIPAL_CHAMPION,
            ..Default::default()
        };
        typed::put(&mut s, &keys::principal(&champion), &p).unwrap();
        typed::put(&mut s, &keys::champion_release(&champion), &ChampionRelease { time_ms: START, slot: 1 }).unwrap();
        typed::put(
            &mut s,
            &keys::champion_term_key(&champion, 0),
            &ChampionTermKey { time_ms: START, key_id: d.key_id, grant_id: d.grant_id },
        )
        .unwrap();
        let g = Capability {
            version: 1,
            grantor: champion,
            grantee_kind: GRANTEE_KEY,
            grantee: d.key_id,
            ops: vec![ACT],
            not_before: START + 1,
            expires_at: END + 1,
            status: Capability::ACTIVE,
            accept_mode: 1,
            created_height: 8,
            ..Default::default()
        };
        typed::put(&mut s, &keys::capability(&d.grant_id), &g).unwrap();
        let k = SessionKey {
            key_type: 2,
            status: SessionKey::ACTIVE,
            public_key: group_key.to_vec(),
            grant_id: d.grant_id,
            added_height: 8,
            ..Default::default()
        };
        typed::put(&mut s, &keys::session_key(&champion, &d.key_id), &k).unwrap();
        (s, d, g, k)
    }

    #[test]
    fn term_and_grant_end_independently() {
        let (mut s, d, mut g, _) = fixture();
        assert!(check_key(&s, d.network, 12, START, &d).is_err());
        check_key(&s, d.network, 12, START + 1, &d).unwrap();
        check_key(&s, d.network, 12, END - 1, &d).unwrap();
        assert!(check_key(&s, d.network, 12, END, &d).is_err());
        assert!(check_key(&s, [9; 32], 12, START + 1, &d).is_err());
        assert!(check_key(&s, d.network, 8, START + 1, &d).is_err());
        g.expires_at = START + 5;
        typed::put(&mut s, &keys::capability(&d.grant_id), &g).unwrap();
        check_key(&s, d.network, 12, START + 4, &d).unwrap();
        assert!(check_key(&s, d.network, 12, START + 5, &d).is_err());
    }

    #[test]
    fn parent_cannot_override_a_sibling_revocation() {
        let (s, d, mut g, k) = fixture();
        let now = START + 2;
        let mut current = Overlay::new(&s);
        check_key(&s, d.network, 12, now, &d).unwrap();
        check_key(&current, d.network, 12, now, &d).unwrap();
        g.status = Capability::REVOKED;
        typed::put(&mut current, &keys::capability(&d.grant_id), &g).unwrap();
        check_key(&s, d.network, 12, now, &d).unwrap();
        assert!(check_key(&current, d.network, 12, now, &d).is_err());
        let changes: &[fn(&mut SessionKey)] = &[
            |v| v.status = SessionKey::REVOKED,
            |v| v.revoked_height = 12,
            |v| v.key_type = 1,
            |v| v.added_height = 12,
            |v| v.public_key[0] ^= 1,
            |v| v.grant_id = [9; 32],
        ];
        for edit in changes {
            let mut changed = k.clone();
            edit(&mut changed);
            let mut sibling = Overlay::new(&s);
            typed::put(&mut sibling, &keys::session_key(&d.champion, &d.key_id), &changed).unwrap();
            assert!(check_key(&sibling, d.network, 12, now, &d).is_err());
        }
    }
}
