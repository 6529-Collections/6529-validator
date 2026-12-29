//! A charter opts in to ST.6 before release with a commitment to this
//! network and Champion. The 1112 v3 decision still creates a type 2 grant. If
//! every distinct incoming holder endorsed it, retain their separate type
//! 16 aggregate for detached storage signatures, once per holder, not seat.
//! No signature on a payment is a signature on a storage request.
use super::*;
use crate::{fees::AcceptedPosition, handlers::champion_lifecycle as life, Params};

pub(super) const DAEMON: u8 = 5;
type Key = (u32, u32, B32, [u8; 48]);

fn marker(network: &B32, id: &B32) -> B32 {
    Abi::tagged("6529.ChampionStorageClock.v1").bytes32(network).bytes32(id).hash()
}

// This selects the record layout only. Both admission and historical
// recovery must independently prove authority at the requested position.
pub(crate) fn storage_binding_key(rules: &chain_tx::Rules, id: &B32) -> Vec<u8> {
    #[cfg(feature = "test-clock")]
    if rules.action_fixture && chain_tx::actions::active(rules) {
        return KeyBuilder::new(0xe14e).b32(id).build();
    }
    let _ = rules;
    KeyBuilder::new(0x1c2e).b32(id).build()
}

fn eligible(s: &dyn StateView, network: &B32, id: &B32, now: u64) -> Result<(), Fail> {
    let life = life::current(s, id)?;
    let ch = typed::get::<typed::Champion, _>(s, &keys::champion(id))?;
    require(
        life.version == 1
            && life.constitution == marker(network, id)
            && !life.resigned
            && !life.dissolved
            && life.charter == ch.charter_hash
            && now < life.rules.dissolve_at
            && ch.paused == 0
            && !ch.freeze().at(now),
        codes::NOT_RELEASED,
    )
}

pub(super) fn install(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    d: &decisions::Committee,
    p: &AcceptedPosition<'_>,
    draw: &draw_history::First,
) -> Result<(), Fail> {
    let id = &d.champion;
    let network = &cx.params.rules.network_id;
    require(p.network == *network, codes::NOT_RELEASED)?;
    if life::current(s, id)?.constitution != marker(network, id) {
        return Ok(());
    }
    let cost = cx.params.rules.prices().faults();
    cx.meter.add(5 * cost.read() + 2 * cost.write() + draw.holders.len() as u64 * cost.signer())?;
    eligible(s, network, id, p.time_ms)?;
    let mut principal = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let key = super::storage_binding_key(&cx.params.rules, id);
    let prev = read(s, &key)?;
    let raw = decisions::flex_key_wire(p, &d.source)?;
    let statement = p61_flex::prefix(&raw).map_err(|_| invariant())?;
    let n = draw.holders.len();
    // Shape and signature already checked by the ordinary preflight.
    let mask = raw.get(statement.encode().len()..).and_then(|r| r.get(..n.div_ceil(8))).ok_or_else(invariant)?;
    let all = (0..n).all(|i| mask[i / 8] & (1 << (i % 8)) != 0);
    require(principal.is_champion() && principal.status == Principal::ACTIVE && all, codes::NOT_RELEASED)?;
    if d.term == 0 {
        require(principal.kind == Principal::PERSON && prev.is_none(), codes::NOT_RELEASED)?;
        principal.kind = DAEMON;
        typed::put(s, &keys::principal(id), &principal)?;
    } else {
        let same = prev.is_some_and(|b| {
            b.len() == 88
                && b[..4] == statement.old_term.to_be_bytes()
                && b[4..8] == statement.old_revision.to_be_bytes()
                && b[8..40] == statement.old_transcript
        });
        require(principal.kind == DAEMON && same, codes::NOT_RELEASED)?;
    }
    let keys: Vec<_> = draw.holders.iter().map(|h| (&h.pubkey, 1)).collect();
    let committee = p
        .bls
        .key_sum(None, &keys)
        .filter(|k| p.bls.decodes_pubkey(k))
        .ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    let mut row = d.term.to_be_bytes().to_vec();
    row.extend(d.revision.to_be_bytes());
    row.extend(d.transcript);
    row.extend(committee);
    write(s, &key, &row)?;
    // Confirm the same read used by ACT and FOLLOW before the child commits.
    let installed = super::storage_key(s, cx.params, id, p.time_ms)?;
    require(installed == (d.term, d.revision, d.transcript, committee), codes::NOT_RELEASED)
}

fn current(s: &dyn StateView, p: &Params, id: &B32, now: u64) -> Result<Key, Fail> {
    require(chain_tx::actions::active(&p.rules) && p.network_id == p.rules.network_id, codes::NOT_RELEASED)?;
    let raw = read(s, &storage_binding_key(&p.rules, id))?.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    let d = decisions::storage_appointment(s, p.network_id, id, now)?;
    eligible(s, &p.network_id, id, now)?;
    require(
        typed::get::<Principal, _>(s, &keys::principal(id))?.kind == DAEMON
            && raw.len() == 88
            && raw[..4] == d.term.to_be_bytes()
            && raw[4..8] == d.revision.to_be_bytes()
            && raw[8..40] == d.transcript,
        codes::NOT_RELEASED,
    )?;
    Ok((d.term, d.revision, d.transcript, raw[40..].try_into().map_err(|_| invariant())?))
}

pub(crate) fn storage_key(s: &dyn StateView, p: &Params, id: &B32, now: u64) -> Result<Key, ExecError> {
    current(s, p, id, now).map_err(|e| match e {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Input("no current storage committee"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_record_family_is_separate_from_the_earlier_test_clock() {
        use chain_tx::{actions, ids::NETWORK_ID_CHAIN_1, rules::Rules, versions};
        let id = [8; 32];
        let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
        for n in 1..=20 {
            r.version = n;
            r.define(versions::definition(n).unwrap());
            if let Some(params) = versions::entry_params(n) {
                r.apply_params(&params).unwrap();
            }
        }
        assert!(actions::active(&r));
        let key = storage_binding_key(&r, &id);
        assert_eq!(key, [&[0x1c, 0x2e][..], &id].concat());
        let mut state = chain_state::State::new();
        let raw = [&1u32.to_be_bytes()[..], &2u32.to_be_bytes(), &[3; 32], &[4; 48]].concat();
        write(&mut state, &key, &raw).unwrap();
        let value = state.get(&key).unwrap().unwrap();
        assert_eq!(value.len(), 92);
        assert_eq!(value, [&[0x1c, 0x2e, 0, 1][..], &raw].concat());
        assert_eq!(read(&state, &key).unwrap(), Some(raw));
        #[cfg(feature = "test-clock")]
        {
            let test = actions::store_calendar();
            let row = test.rules_at(u64::MAX).unwrap();
            assert!(actions::active(row));
            let old = storage_binding_key(row, &id);
            assert_eq!(old, [&[0xe1, 0x4e][..], &id].concat());
            assert_eq!(read(&state, &old).unwrap(), None);
            assert_eq!(state.set(&old, value), Err(chain_state::StateError::ValueFamily));
            assert_eq!(read(&state, &old).unwrap(), None);
            state.set(&old, [&old[..2], &[0, 2], &[7; 88]].concat()).unwrap();
            assert!(read(&state, &old).is_err());
            write(&mut state, &old, &[9; 88]).unwrap();
            assert_eq!(read(&state, &old).unwrap(), Some(vec![9; 88]));
            assert_eq!(read(&state, &key).unwrap().unwrap()[8..40], [3; 32]);
        }
    }

    #[test]
    fn consent_binds_both_the_chain_and_the_champion() {
        let chain = chain_tx::ids::NETWORK_ID_CHAIN_1;
        let id = [9; 32];
        assert_ne!(marker(&chain, &id), marker(&[1; 32], &id));
        assert_ne!(marker(&chain, &id), marker(&chain, &[8; 32]));
        let original = Abi::tagged("6529.ChampionStorageClock.v1").bytes32(&[1; 32]).bytes32(&id).hash();
        assert_eq!(marker(&[1; 32], &id), original);
    }
}
