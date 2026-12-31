//! Compare an independently drawn wake review. This proposal neither
//! selects an operation nor authenticates a committee or posts a root.
//! Missing retained evidence always prevents an effect.
use super::*;
use crate::typed::{self, AddressBinding, Principal, Provider};
use chain_state::{
    keys,
    state::{Diff, Overlay, StateView},
};
use chain_tx::{ai_ops, hash::Abi};

// The two immutable commitments have no ordinary writer yet. Only tests
// simulate the committee-accepted wake and the epoch's frozen roster.
const SEALED_WAKE: u16 = 0xe16b;
const ROSTER: u16 = 0xe16c;
const COUNTED: u16 = 0xe16d;
const PROJECTION: bool = true;
const DRAW: &str = "6529.AI.ChampionDraw.v1";
const SAMPLE: &str = "6529.AI.ChampionAudit.v1";
const ROLE: &str = "wake auditor";
const MAX_SEATS: usize = 8;

/// The stored wake identifies the executed act and its providers. The
/// post must additionally bind the leaf, act membership, historical
/// holders, counted wake number and effective sampling rules at closure.
/// None can be inferred from the transaction's watcher.
#[derive(Clone)]
pub struct Wake {
    pub champion: B32,
    pub act: B32,
    pub number: u64,
    pub leaf: B32,
    pub runner_holder: B32,
    pub watcher_holder: B32,
    pub root: B32,
    pub minute: u32,
    pub poster: B32,
    pub posted: u64,
    pub index: u32,
    pub count: u32,
    pub path: Vec<B32>,
    pub sample_bps: u16,
    pub mandatory: bool,
}
#[derive(Clone)]
pub struct Seat {
    pub account: B32,
    pub holder: B32,
    pub wallet: B32,
    pub weight: u32,
}
#[derive(Clone)]
pub struct Report {
    pub wake: Wake,
    pub pool: Vec<Seat>,
    pub reasons: B32,
    pub breach: bool,
}

fn check(ok: bool) -> Result<(), Fail> {
    require(ok, 0x3111)
}
fn nonzero(words: &[B32]) -> Result<(), Fail> {
    check(!words.contains(&ZERO32))
}
fn roster_key(id: &B32, epoch: u64) -> Vec<u8> {
    KeyBuilder::new(ROSTER).b32(id).u64(epoch).build()
}
fn counted_key(w: &Wake) -> Vec<u8> {
    KeyBuilder::new(COUNTED).b32(&w.champion).u64(w.number).build()
}
fn sealed(network: &B32, w: &Wake, act: &[u8]) -> B32 {
    Abi::tagged("6529.fixture.CountedChampionWake.v1")
        .bytes32(network)
        .bytes32(&w.champion)
        .uint(w.number.into())
        .bytes32(&w.act)
        .bytes32(&chain_tx::hash::keccak256(act))
        .bytes32(&w.leaf)
        .bytes32(&w.runner_holder)
        .bytes32(&w.watcher_holder)
        .uint(3)
        .uint(w.minute.into())
        .bytes32(&w.poster)
        .uint(w.posted.into())
        .uint(w.index.into())
        .uint(w.count.into())
        .bytes32(&w.root)
        .uint(w.sample_bps.into())
        .uint(u128::from(w.mandatory))
        .hash()
}
fn roster(network: &B32, w: &Wake, epoch: u64, pool: &[Seat]) -> B32 {
    let mut rows = Abi::tagged("6529.fixture.WakeAuditPool.v1")
        .bytes32(network)
        .bytes32(&w.champion)
        .uint(epoch.into())
        .bytes32(&chain_tx::hash::keccak256(ROLE.as_bytes()))
        .uint(pool.len() as u128);
    for m in pool {
        rows = rows.bytes32(&m.account).bytes32(&m.holder).bytes32(&m.wallet).uint(m.weight.into());
    }
    rows.hash()
}

// The same ordered list commitment used by standing storage. Odd final
// nodes advance without a sibling. Extra and missing nodes both fail.
fn included(w: &Wake) -> Result<(), Fail> {
    check(w.count <= 1 << 20 && w.index < w.count && w.path.len() <= 20)?;
    let (mut width, mut pos, mut node) = (w.count, w.index, w.leaf);
    let mut hashes = w.path.iter();
    while width > 1 {
        if pos & 1 == 1 || pos + 1 < width {
            let next = *hashes.next().ok_or(Fail::field(0x3111, 0))?;
            let (left, right) = if pos & 1 == 1 { (next, node) } else { (node, next) };
            node = Abi::tagged("6529.MerkleNode.v1").bytes32(&left).bytes32(&right).hash();
        }
        width = width.div_ceil(2);
        pos /= 2;
    }
    check(
        hashes.next().is_none()
            && Abi::tagged("6529.AI.ChampionRoot.v1").uint(w.count.into()).bytes32(&node).hash() == w.root,
    )
}

fn offset(tag: &str, network: &B32, w: &Wake, mix: &B32, total: u64) -> u64 {
    let h = Abi::tagged(tag)
        .bytes32(network)
        .bytes32(&w.champion)
        .bytes32(&chain_tx::hash::keccak256(ROLE.as_bytes()))
        .bytes32(&w.leaf)
        .bytes32(mix)
        .hash();
    h.into_iter().fold(0u128, |n, b| ((n << 8) + u128::from(b)) % u128::from(total)) as u64
}

fn chosen<'a>(
    network: &B32,
    w: &Wake,
    pool: &'a [Seat],
    mix: &B32,
    runner: &B32,
    watcher: &B32,
) -> Result<&'a Seat, Fail> {
    require((3..=MAX_SEATS).contains(&pool.len()), 0x3119)?;
    let mut holders = Vec::new();
    let mut total = 0u64;
    let mut eligible = Vec::new();
    for (i, m) in pool.iter().enumerate() {
        nonzero(&[m.account, m.holder, m.wallet])?;
        check(m.weight != 0 && (i == 0 || pool[i - 1].account < m.account))?;
        check(!pool[..i].iter().any(|a| a.wallet == m.wallet))?;
        if !holders.contains(&m.holder) {
            holders.push(m.holder);
        }
        // The opt-in producer, not this action, must attest the holder,
        // registration and weight for every seat at the draw epoch.
        if m.account == *runner || m.account == *watcher || m.holder == w.runner_holder || m.holder == w.watcher_holder
        {
            continue;
        }
        total += u64::from(m.weight);
        eligible.push((total, m));
    }
    require(holders.len() >= 3 && total > 0, 0x3119)?;
    let n = offset(DRAW, network, w, mix, total);
    eligible.into_iter().find(|(limit, _)| n < *limit).map(|(_, m)| m).ok_or_else(invariant)
}

fn authorize(s: &dyn StateWrite, cx: &Cx<'_>, seat: &Seat) -> Result<(), Fail> {
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)) };
    let h = cx.header;
    check(
        h.key_type == 1
            && h.principal == seat.account
            && h.key_id == seat.wallet
            && h.key_id == address_word(address)
            && *address != [0; 20]
            && h.auth_ref == ZERO32
            && h.sponsor_ref == ZERO32
            && cx.cosigners.is_empty()
            && cx.signer_key.is_none()
            && cx.signed.is_empty(),
    )?;
    let who = typed::get::<Principal, _>(s, &keys::principal(&seat.account))?;
    let binding = typed::get::<AddressBinding, _>(s, &keys::address_binding(address))?;
    check(
        who.kind == Principal::PERSON
            && who.status == Principal::ACTIVE
            && !who.is_champion()
            && who.anchor == *address
            && binding.principal_id == seat.account
            && binding.via == AddressBinding::ANCHOR,
    )?;
    let p = typed::get::<Provider, _>(s, &keys::provider(&seat.wallet))?;
    check(
        p.status == ai_ops::status::ACTIVE
            && p.offers & ai_ops::offer::VM != 0
            && !p.keys.is_empty()
            && !barred(s, &seat.account)?,
    )
}

/// A transaction cannot call this probe. The application must supply the
/// already authenticated signer and the immediate preceding state. Effects
/// are returned as one disposable diff only after every check succeeds.
pub fn inspect(state: &dyn StateView, cx: &Cx<'_>, report: &Report) -> Result<Diff, Fail> {
    let rules = &cx.params.rules;
    require(
        PROJECTION
            && rules.joint_version() == 19
            && rules.joint_19()
            && !rules.runs(0x1114, 1)
            && rules.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1
            && cx.header.rule_version == rules.version,
        codes::UNKNOWN_VERSION,
    )?;
    let mut view = Overlay::new(state);
    adjudicate(&mut view, cx, report)?;
    Ok(view.into_diff())
}
fn adjudicate(s: &mut dyn StateWrite, cx: &Cx<'_>, report: &Report) -> Result<(), Fail> {
    let w = &report.wake;
    let id = &w.champion;
    let network = &cx.params.rules.network_id;
    let now = cx.block.time_ms;
    nonzero(&[*id, w.act, w.leaf, w.root, w.poster, w.runner_holder, w.watcher_holder, report.reasons])?;
    check(w.sample_bps <= 10000 && w.runner_holder != w.watcher_holder)?;
    let finding = subject(FINDING, id, &w.act);
    let counted = counted_key(w);
    require(read(s, &finding)?.is_none() && read(s, &counted)?.is_none(), codes::ALREADY_EXISTS)?;
    let fact = read(s, &subject(WAKE, id, &w.act))?.ok_or(Fail::field(codes::NOT_FOUND, 0))?;
    if fact.len() != 74 {
        return Err(invariant());
    }
    let runner: B32 = fact[..32].try_into().map_err(|_| invariant())?;
    let watcher: B32 = fact[32..64].try_into().map_err(|_| invariant())?;
    let kind = u16::from_be_bytes(fact[64..66].try_into().map_err(|_| invariant())?);
    let acted = u64::from_be_bytes(fact[66..].try_into().map_err(|_| invariant())?);
    nonzero(&[runner, watcher])?;
    check(runner != watcher && kind != 0 && acted <= w.posted)?;
    let minute_end = (u64::from(w.minute) + 1) * 60000;
    check(w.posted >= minute_end && w.posted - minute_end < 60000)?;
    let seal = sealed(network, w, &fact);
    check(read(s, &subject(SEALED_WAKE, id, &w.act))?.as_deref() == Some(&seal[..]))?;
    included(w)?;
    // The root's block belongs to the epoch that ends strictly after it.
    // Never take a caller's choice of epoch or an in-progress mix.
    let clock = &cx.params.epochs;
    let epoch = clock.epoch_at(w.posted);
    require(now >= w.posted && now - acted < 7 * DAY && clock.epoch_at(now) > epoch, codes::LIMIT)?;
    let mix = chain_state::randao::mix_of(&*s, epoch)?.ok_or(Fail::field(codes::NOT_FOUND, 0))?;
    check(w.mandatory || offset(SAMPLE, network, w, &mix, 10000) < u64::from(w.sample_bps))?;
    require((3..=MAX_SEATS).contains(&report.pool.len()), 0x3119)?;
    let root = roster(network, w, epoch, &report.pool);
    check(read(s, &roster_key(id, epoch))?.as_deref() == Some(&root[..]))?;
    let seat = chosen(network, w, &report.pool, &mix, &runner, &watcher)?;
    authorize(s, cx, seat)?;
    // Preserve the original act, payee, funding and membership. Never
    // shorten an existing restriction or compound the sample multiplier.
    let watch = KeyBuilder::new(WATCH).b32(id).build();
    let new_watch = until(s, &watch)?.max(now.checked_add(30 * DAY).ok_or_else(invariant)?);
    let pause = kind_key(id, kind);
    let new_pause = if report.breach {
        let end = until(s, &pause)?.max(now.checked_add(7 * DAY).ok_or_else(invariant)?);
        end.checked_add(30 * DAY).ok_or_else(invariant)?;
        Some(end)
    } else {
        None
    };
    let bar = !barred(s, &runner)?;
    let bytes = [&seat.account[..], &report.reasons, &[u8::from(report.breach)], &now.to_be_bytes()].concat();
    write(s, &finding, &bytes)?;
    write(s, &counted, &[&seal[..], &root, &mix, &epoch.to_be_bytes(), &w.act].concat())?;
    if bar {
        write(s, &KeyBuilder::new(BAR).b32(&runner).build(), &w.act)?;
    }
    write(s, &watch, &new_watch.to_be_bytes())?;
    if let Some(end) = new_pause {
        write(s, &pause, &end.to_be_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
