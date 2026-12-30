//! Test-clock builders for private, signed block fixtures. These functions
//! only read stored decisions and construct signing preimages. Execution
//! checks the resulting bytes independently, including every signer.
use super::{budget::Charge, decisions, draw_history::First, p61_flex as profile, timeline::Timeline};
use crate::handlers::standing::follow::{producer::Authorizer, Revision};
use chain_state::State;
pub mod imports;
use chain_tx::{
    actions::{self, NET},
    champion_lifecycle as ch,
    hash::{B32, ZERO32},
    ids,
    schema::Value::{self, Struct, Uint},
    Rules, TxHeader,
};

pub fn document(founder: &B32, asset: &B32, recipient: &B32, per_act: u128, per_day: u128) -> B32 {
    decisions::actions::direct_document(&NET, founder, asset, recipient, per_act, per_day).unwrap()
}

/// The clocks of the first accepted round are computed by the real
/// timeline. A caller cannot set a deadline or move the frame position.
pub fn attempt(t: &Timeline<'_>, id: &B32) -> (u16, Option<u64>, Option<u64>) {
    first_attempt(t, id, 0)
}

pub fn first_attempt(t: &Timeline<'_>, id: &B32, term: u32) -> (u16, Option<u64>, Option<u64>) {
    let a = t.attempt(id, term, 0).unwrap();
    (a.floor, a.round2, a.results_start)
}

fn terms(r: &Rules, h: &TxHeader) -> profile::Terms {
    assert!(actions::store_profile(r) || imports::profile(r));
    assert_eq!(h.rule_version, r.version);
    profile::Terms {
        asset: r.currency_asset,
        max_fee: h.max_fee,
        max_work: h.max_work,
        max_bytes: 4096,
        expires_at: h.expires_at,
        tip_per_ru: h.tip_per_ru,
    }
}

pub fn bits(d: &First) -> Vec<u8> {
    let mut v = vec![0; d.holders.len().div_ceil(8)];
    for i in 0..d.holders.len() {
        v[i / 8] |= 1 << (i % 8);
    }
    v
}

pub struct Evidence {
    pub first_id: B32,
    pub first_digest: B32,
    pub second_id: B32,
    pub second_digest: B32,
    pub group_key: B32,
    pub transcript: B32,
    pub floor: u16,
    pub round1s: B32,
    pub grant_id: B32,
    pub installed_ms: u64,
}

pub fn appointment(
    d: &First,
    r: &Rules,
    h: &TxHeader,
    outcome: Evidence,
    sign: impl FnOnce(&B32) -> [u8; 96],
) -> Value {
    assert_eq!((d.network, d.rule, d.term), (NET, r.version, 0));
    let statement = draft(d, r, h, outcome);
    let signature = sign(&statement.digest(profile::DRAW).unwrap());
    appointment_body(&statement, d, &signature, None)
}

fn draft(d: &First, r: &Rules, h: &TxHeader, outcome: Evidence) -> profile::Statement {
    let terms = terms(r, h);
    let key_id = ids::key_id(2, &outcome.group_key);
    profile::Statement {
        network: NET,
        rule: d.rule,
        champion: d.champion,
        release_slot: d.release_slot,
        release_ms: d.release_ms,
        anchor_height: d.anchor_height,
        anchor_root: d.anchor_root,
        policy: d.policy.binding,
        trigger_slot: d.trigger_slot,
        trigger_epoch: d.trigger_epoch,
        draw_epoch: d.draw_epoch,
        draw_day: d.draw_day,
        draw_root: d.draw_root,
        mix: d.mix,
        table: d.table,
        authority: d.authority(),
        seats: d.policy.seats,
        threshold: d.policy.threshold,
        attempt: 0,
        first_id: outcome.first_id,
        first_digest: outcome.first_digest,
        second_id: outcome.second_id,
        second_digest: outcome.second_digest,
        group_key: outcome.group_key,
        transcript: outcome.transcript,
        floor: outcome.floor,
        round1s: outcome.round1s,
        key_id,
        grant_id: outcome.grant_id,
        installed_ms: outcome.installed_ms,
        old_source: ZERO32,
        old_height: 0,
        old_tx: 0,
        old_ordinal: 0,
        old_term: 0,
        old_revision: 0,
        old_key_id: ZERO32,
        old_grant_id: ZERO32,
        old_transcript: ZERO32,
        old_authority: ZERO32,
        term: d.term,
        revision: d.term.checked_add(1).unwrap(),
        terms,
        valid_from_ms: h.not_before,
        expires_ms: terms.expires_at,
    }
}

/// The predecessor and its exact accepted position come from the same
/// branch that will receive the signed second appointment. Endorse both
/// roles even if a validator happens to win seats in both draws.
pub fn successor(
    p: Position<'_>,
    prior: &First,
    d: &First,
    outcome: Evidence,
    sign: impl Fn(&First, &B32) -> [u8; 96],
) -> Value {
    assert_eq!((d.network, d.rule, d.term), (NET, p.rules.version, 1));
    let old = record(p.parent, &d.champion);
    assert_eq!(prior.authority(), old.authority);
    assert!(old.at.height < p.height);
    let statement = profile::Statement {
        old_source: old.source,
        old_height: old.at.height,
        old_tx: old.at.transaction,
        old_ordinal: old.at.ordinal,
        old_term: old.term,
        old_revision: old.revision,
        old_key_id: old.key_id,
        old_grant_id: old.grant_id,
        old_transcript: old.transcript,
        old_authority: old.authority,
        ..draft(d, p.rules, p.header, outcome)
    };
    let fresh = sign(d, &statement.digest(profile::DRAW).unwrap());
    let outgoing = sign(prior, &statement.digest(profile::PREVIOUS).unwrap());
    appointment_body(&statement, d, &fresh, Some((prior, &outgoing)))
}

fn appointment_body(
    statement: &profile::Statement,
    d: &First,
    incoming: &[u8; 96],
    previous: Option<(&First, &[u8; 96])>,
) -> Value {
    let mut wire = statement.encode();
    wire.extend(bits(d));
    wire.extend(incoming);
    if let Some((old, proof)) = previous {
        wire.extend(bits(old));
        wire.extend(proof);
    }
    Struct(vec![
        Value::b32(&d.champion),
        Uint(statement.term.into()),
        Uint(statement.revision.into()),
        Uint(d.draw_day.into()),
        Value::b32(&statement.key_id),
        Value::b32(&statement.round1s),
        Value::b32(&statement.source().unwrap()),
        Value::Bytes(wire),
    ])
}

pub struct Installed {
    pub key_id: B32,
    pub grant_id: B32,
    pub approval: Authorizer,
}

fn record(s: &State, id: &B32) -> decisions::Committee {
    let (k, seats) = decisions::previous(s, id, 1).unwrap().unwrap();
    assert!(seats.is_empty());
    assert_eq!((k.champion, k.network, k.term, k.revision), (*id, NET, 0, 1));
    k
}

pub fn installed(s: &State, id: &B32) -> Installed {
    installation(record(s, id))
}

pub fn current(s: &State, id: &B32, time: u64) -> Installed {
    installation(decisions::storage_appointment(s, NET, id, time).unwrap())
}

fn installation(k: decisions::Committee) -> Installed {
    Installed {
        key_id: k.key_id,
        grant_id: k.grant_id,
        approval: Authorizer {
            source: k.source,
            revision: Revision { term: k.term, revision: k.revision, transcript: k.transcript },
            height: k.at.height,
            transaction: k.at.transaction,
        },
    }
}

pub struct Position<'a> {
    pub parent: &'a State,
    pub height: u64,
    pub rules: &'a Rules,
    pub header: &'a TxHeader,
}

pub fn payment(
    p: Position<'_>,
    d: &First,
    act: &ch::Act,
    runner: impl FnOnce(&B32) -> [u8; 64],
    committee: impl FnOnce(&B32) -> [u8; 96],
) -> Value {
    use decisions::{Action, Payment, Point, Request};
    let terms = terms(p.rules, p.header);
    let key = record(p.parent, &d.champion);
    assert_eq!(
        (p.header.principal, p.header.key_id, p.header.auth_ref, p.header.key_type),
        (d.champion, key.key_id, key.grant_id, 2)
    );
    assert_eq!((d.network, d.rule, d.term), (NET, p.rules.version, 0));
    assert_eq!((act.index, act.kind, act.mandate, act.auditor), (0, 1, 0, ZERO32));
    let version = 1;
    let (term, revision, committee_source) = (key.term, key.revision, key.source);
    let digest = act.digest(&NET, &terms.asset, &d.champion, version);
    let request = Request {
        network: NET,
        champion: d.champion,
        digest,
        version,
        source: ZERO32,
        at: Point { height: p.height, transaction: 0, ordinal: 0 },
        authority_at: key.at,
        committee_source,
        term,
        revision,
        roster_root: key.roster_root,
        wake: act.wake,
        index: act.index,
        leaf: act.leaf,
        runner: act.runner,
        auditor: ZERO32,
        expires: act.expires,
    };
    let charge = Charge {
        champion: d.champion,
        budget: ZERO32,
        quote: ZERO32,
        op: ch::ACT,
        term,
        revision,
        subject: digest,
        amount: terms.max_fee,
    };
    let hold = Charge { op: 0x0f20, amount: 0, ..charge };
    let mut a = Action {
        request,
        asset: terms.asset,
        charge,
        hold,
        payments: vec![Payment { recipient: act.recipient, amount: act.amount, mandate: 0 }],
    };
    a.request.source = profile::action_source(d.rule, &a, None, &terms).unwrap();
    let approve = profile::action_digest(d.rule, &a, None, &terms).unwrap();
    let compact = decisions::actions::flex_preimage(&a).unwrap();
    let row = Struct(vec![
        Value::b32(&d.champion),
        Uint(version.into()),
        Uint(act.wake.into()),
        Uint(0),
        Uint(1),
        Value::b32(&act.recipient),
        Uint(act.amount),
        Value::b32(&act.leaf),
        Value::b32(&act.runner),
        Value::b32(&ZERO32),
        Uint(act.expires.into()),
        Uint(0),
        Uint(0),
        Uint(0),
        Value::Bytes(runner(&digest).to_vec()),
        Value::Bytes(vec![0; 64]),
    ]);
    Struct(vec![
        Value::b32(&a.request.source),
        Value::List(vec![row]),
        Value::Bytes(bits(d)),
        Value::Bytes(committee(&approve).to_vec()),
        Value::Bytes(compact),
        Struct(vec![
            Value::b32(&terms.asset),
            Uint(terms.max_fee),
            Uint(terms.max_work.into()),
            Uint(terms.expires_at.into()),
            Uint(terms.tip_per_ru),
            Uint(terms.max_bytes.into()),
        ]),
    ])
}
