//! A payer chooses one completed act and one kind of review. Each new
//! page needs another signed transaction by that payer. There is no
//! scheduler, debit instruction, subsidy or automatic extension.
use super::{
    pool::{self, Seat},
    *,
};
use crate::{
    handlers::{champion_anchor, network},
    params::Env,
    typed::{self, Champion, Principal},
};
use chain_state::{keys, randao};
use chain_tx::{
    champion_governance::finding::{self as wire, Form},
    hash::Abi,
    schema::Reader,
};

const RECEIPT: u16 = 0xe16f;
const RECORD: u16 = 0x1416;
const MINUTE: u64 = 60_000;
const KEEP: u64 = 7 * DAY;
const WRONG: u16 = 0x3111;
const OPEN: u8 = 1;
const READY: u8 = 2;
const REVOKED: u8 = 3;
const DONE: u8 = 4;
fn scope(f: &Form) -> B32 {
    Abi::tagged("6529.AI.ChampionReviewScope.v1").bytes32(&f.champion).bytes32(&f.digest).uint(f.source.into()).hash()
}
fn shared(f: &Form) -> Vec<u8> {
    KeyBuilder::new(RECEIPT).u8(1).b32(&scope(f)).build()
}
fn row(f: &Form, n: u32) -> Vec<u8> {
    KeyBuilder::new(RECEIPT).u8(2).b32(&scope(f)).u32(n).build()
}
fn grant(f: &Form, ticket: &B32) -> Vec<u8> {
    KeyBuilder::new(RECEIPT).u8(3).b32(&scope(f)).b32(ticket).build()
}
fn paid(f: &Form, payer: &B32) -> Vec<u8> {
    KeyBuilder::new(RECEIPT).u8(4).b32(&scope(f)).b32(payer).build()
}
fn outcome(f: &Form, source: u8) -> Vec<u8> {
    KeyBuilder::new(RECORD).b32(&f.champion).b32(&f.digest).u8(source).build()
}

#[derive(Clone, Default)]
struct Consent {
    ticket: B32,
    payer: B32,
    wallet: B32,
    leaf: B32,
    runner: B32,
    recipient: B32,
    previous: B32,
    previous_wallet: B32,
    roster: B32,
    number: u64,
    kind: u16,
    rate: u16,
    balance: u128,
    expires: u64,
    revision: u64,
    count: u32,
    scan: u32,
    eligible: u32,
    epoch: u64,
    status: u8,
}

impl Consent {
    fn store(&self, s: &mut dyn StateWrite, f: &Form) -> Result<(), Fail> {
        let mut grant_bytes = [self.payer, self.wallet].concat();
        grant_bytes.extend(self.rate.to_be_bytes());
        grant_bytes.extend(self.balance.to_be_bytes());
        grant_bytes.extend(self.expires.to_be_bytes());
        grant_bytes.push(u8::from(self.status == REVOKED));
        write(s, &grant(f, &self.ticket), &grant_bytes)?;
        if self.status == REVOKED {
            return Ok(());
        }
        let mut bytes =
            [self.leaf, self.runner, self.recipient, self.previous, self.previous_wallet, self.roster].concat();
        bytes.extend(self.number.to_be_bytes());
        bytes.extend(self.kind.to_be_bytes());
        bytes.extend(self.revision.to_be_bytes());
        bytes.extend(self.count.to_be_bytes());
        bytes.extend(self.scan.to_be_bytes());
        bytes.extend(self.eligible.to_be_bytes());
        bytes.extend(self.epoch.to_be_bytes());
        bytes.push(self.status);
        write(s, &shared(f), &bytes)
    }
    fn restore(&mut self, raw: &[u8], source: u8) -> Result<(), Fail> {
        let mut r = Reader::new(raw);
        let bad = |_| invariant();
        self.leaf = r.b32().map_err(bad)?;
        self.runner = r.b32().map_err(bad)?;
        self.recipient = r.b32().map_err(bad)?;
        self.previous = r.b32().map_err(bad)?;
        self.previous_wallet = r.b32().map_err(bad)?;
        self.roster = r.b32().map_err(bad)?;
        self.number = r.u64().map_err(bad)?;
        self.kind = r.u16().map_err(bad)?;
        self.revision = r.u64().map_err(bad)?;
        self.count = r.u32().map_err(bad)?;
        self.scan = r.u32().map_err(bad)?;
        self.eligible = r.u32().map_err(bad)?;
        self.epoch = r.u64().map_err(bad)?;
        self.status = r.u8().map_err(bad)?;
        r.finish().map_err(bad)?;
        if !matches!(self.status, OPEN | READY | DONE)
            || self.count == 0
            || self.eligible > self.scan
            || self.scan > self.count
            || (self.status == OPEN && (self.scan == self.count || self.epoch != 0))
            || (self.status != OPEN
                && (self.scan != self.count
                    || self.epoch == 0
                    || self.eligible < if source == wire::RECHECK { 2 } else { 1 }))
            || [self.leaf, self.runner, self.recipient, self.roster].contains(&ZERO32)
            || (source == wire::RECHECK) != (self.previous != ZERO32)
            || (self.previous != ZERO32) != (self.previous_wallet != ZERO32)
        {
            return Err(invariant());
        }
        Ok(())
    }
    fn load(s: &dyn StateWrite, f: &Form) -> Result<Self, Fail> {
        let raw = read(s, &grant(f, &f.request))?.ok_or(Fail::field(codes::NOT_FOUND, 5))?;
        let mut r = Reader::new(&raw);
        let bad = |_| invariant();
        let mut a = Self {
            ticket: f.request,
            payer: r.b32().map_err(bad)?,
            wallet: r.b32().map_err(bad)?,
            rate: r.u16().map_err(bad)?,
            balance: r.u128().map_err(bad)?,
            expires: r.u64().map_err(bad)?,
            ..Self::default()
        };
        let revoked = r.u8().map_err(bad)?;
        r.finish().map_err(bad)?;
        if revoked > 1
            || !(1..=10000).contains(&a.rate)
            || [a.ticket, a.wallet, a.payer].contains(&ZERO32)
            || read(s, &paid(f, &a.payer))?.as_deref() != Some(&a.ticket)
        {
            return Err(invariant());
        }
        a.restore(&read(s, &shared(f))?.ok_or_else(invariant)?, f.source)?;
        if revoked == 1 {
            a.status = REVOKED;
        }
        Ok(a)
    }
    fn spend(&mut self, cx: &Cx<'_>) -> Result<(), Fail> {
        require(cx.header.principal == self.payer && cx.header.key_id == self.wallet, codes::KEY_NOT_BOUND)?;
        self.balance = self.balance.checked_sub(cx.header.max_fee).ok_or(Fail::field(codes::LIMIT, 8))?;
        Ok(())
    }
}

fn included(q: &wire::Request, leaf: B32, root: B32, count: u32) -> Result<(), Fail> {
    require(count <= 1 << wire::MAX_PATH && q.index < count, WRONG)?;
    let (mut width, mut pos, mut node) = (count, q.index, leaf);
    let mut path = q.path.iter();
    while width > 1 {
        if pos & 1 == 1 || pos + 1 < width {
            let peer = *path.next().ok_or(Fail::field(WRONG, 8))?;
            let (left, right) = if pos & 1 == 1 { (peer, node) } else { (node, peer) };
            node = Abi::tagged("6529.MerkleNode.v1").bytes32(&left).bytes32(&right).hash();
        }
        width = width.div_ceil(2);
        pos /= 2;
    }
    require(
        path.next().is_none()
            && Abi::tagged("6529.AI.ChampionRoot.v1").uint(count.into()).bytes32(&node).hash() == root,
        WRONG,
    )
}

fn consent(s: &dyn StateWrite, cx: &Cx<'_>, f: &Form) -> Result<Consent, Fail> {
    let q = f.terms.as_ref().ok_or(Fail::field(codes::MALFORMED, 10))?;
    require(*cx.tx_id != ZERO32 && cx.header.max_fee <= f.max_cost, codes::LIMIT)?;
    require(
        read(s, &paid(f, &cx.header.principal))?.is_none() && read(s, &grant(f, cx.tx_id))?.is_none(),
        codes::ALREADY_EXISTS,
    )?;
    let id = &f.champion;
    let missing = || Fail::field(codes::NOT_FOUND, 4);
    let wake = read(s, &subject(WAKE, id, &f.digest))?.ok_or_else(missing)?;
    let mut data = Reader::new(&wake);
    let runner = data.b32().map_err(|_| invariant())?;
    let auditor = data.b32().map_err(|_| invariant())?;
    let kind = data.u16().map_err(|_| invariant())?;
    let at = data.u64().map_err(|_| invariant())?;
    data.finish().map_err(|_| invariant())?;
    let act = Act {
        runner,
        auditor,
        kind,
        wake: q.number,
        index: q.position,
        mandate: q.mandate,
        recipient: q.recipient,
        amount: q.amount,
        leaf: q.memory,
        expires: q.act_expiry,
    };
    let settled = KeyBuilder::new(0xe155).b32(id).u64(q.number).u16(q.position).build();
    require(
        auditor == ZERO32
            && runner != ZERO32
            && kind == 1
            && read(s, &settled)?.as_deref() == Some(&f.digest)
            && act.digest(&cx.params.network_id, &q.asset, id, q.version) == f.digest,
        WRONG,
    )?;
    let minute = u32::try_from(at / MINUTE).map_err(|_| invariant())?;
    let end = (u64::from(minute) + 1) * MINUTE;
    let deadline = end + 2 * u64::from(cx.params.rules.slot_ms);
    let now = cx.block.time_ms;
    let (root, count, posted) = champion_anchor::champion_root(s, minute, &q.poster)?.ok_or_else(missing)?;
    require(
        (end..deadline).contains(&posted) && posted <= now && now < f.expires && f.expires - posted <= KEEP,
        0x3120,
    )?;
    let leaf = wire::leaf(&cx.params.network_id, id, q.number, &f.digest, &q.memory);
    included(q, leaf, root, count)?;
    let (previous, previous_wallet) = if f.source == wire::RECHECK {
        let approval = read(s, &outcome(f, wire::WAKE))?.ok_or_else(missing)?;
        require(approval.len() == 169 && approval[0] == wire::APPROVE, WRONG)?;
        (approval[1..33].try_into().map_err(|_| invariant())?, approval[33..65].try_into().map_err(|_| invariant())?)
    } else {
        (ZERO32, ZERO32)
    };
    let (revision, count) = pool::head(s, id)?;
    require(count > 0, 0x3119)?;
    let mut a = Consent {
        ticket: *cx.tx_id,
        payer: cx.header.principal,
        wallet: cx.header.key_id,
        leaf,
        runner,
        recipient: q.recipient,
        previous,
        previous_wallet,
        number: q.number,
        kind,
        rate: f.rate,
        balance: f.max_cost,
        expires: f.expires,
        revision,
        count,
        scan: 0,
        eligible: 0,
        epoch: 0,
        status: OPEN,
        roster: Abi::tagged("6529.AI.ChampionReviewers.v1")
            .bytes32(&scope(f))
            .uint(revision.into())
            .uint(count.into())
            .hash(),
    };
    if let Some(snapshot) = read(s, &shared(f))? {
        a.restore(&snapshot, f.source)?;
        require(a.status != DONE, codes::ALREADY_EXISTS)?;
        require((revision, count) == (a.revision, a.count), codes::STALE_VERSION)?;
        require(
            a.leaf == leaf
                && a.runner == runner
                && a.recipient == q.recipient
                && a.number == q.number
                && a.previous == previous
                && a.previous_wallet == previous_wallet
                && a.kind == kind,
            WRONG,
        )?;
    }
    Ok(a)
}

// Only a retained joint committee can supply review exclusions. Read
// the original payment term and the active term, even across a rotation.
// Include each validator's assigned and current account and both owners.
// No proposed reviewer can substitute a cheaper or private roster.
fn conflicts(s: &dyn StateWrite, cx: &Cx<'_>, f: &Form, a: &Consent) -> Result<Vec<B32>, Fail> {
    use super::super::{authority, decisions};
    use chain_tx::champion_keys::term_of;

    let id = &f.champion;
    let now = cx.block.time_ms;
    let release_key = keys::champion_release(id);
    require(chain_state::records::exists(s, &release_key)?, codes::NOT_RELEASED)?;
    let release = typed::get::<typed::ChampionRelease, _>(s, &release_key)?.time_ms;
    let raw = read(s, &subject(WAKE, id, &f.digest))?.ok_or_else(invariant)?;
    if raw.len() != 74 || raw[..32] != a.runner {
        return Err(invariant());
    }
    let paid = u64::from_be_bytes(raw[66..].try_into().map_err(|_| invariant())?);
    let term = |t| term_of(release, t).and_then(|v| v.checked_add(1)).ok_or(Fail::field(codes::TERM_CLOSED, 0));
    let original = term(paid)?;
    let current = term(now)?;
    require(paid <= now && original <= current, codes::TERM_CLOSED)?;
    let day = cx.block.cycle_day().ok_or_else(invariant)?;
    let founder = typed::get::<Champion, _>(s, &keys::champion(id))?.founder;
    let mut list = Vec::new();
    for revision in [original, current] {
        let (d, legacy) = decisions::previous(s, id, revision)?.ok_or(Fail::field(codes::NOT_RELEASED, 0))?;
        require(
            d.network == cx.params.network_id && d.at.height <= cx.block.height && legacy.is_empty(),
            codes::TERM_CLOSED,
        )?;
        if revision == current {
            decisions::installed_term(s, &d)?;
        }
        let rows = authority::review_rows(s, &d, if revision == original { paid } else { now })?;
        for old in rows {
            list.push(old.account);
            list.push(network::owner(s, &old.account)?);
            // RosterLists reads the authenticated day list outside the
            // point-read adapter. Account for each lookup separately.
            cx.meter.add(cx.params.rules.prices().read())?;
            if let Some(live) = cx.rosters.find(day, &old.key_id)? {
                if live.key_id != old.key_id || live.pubkey != old.pubkey || live.account == ZERO32 {
                    return Err(invariant());
                }
                list.push(live.account);
                list.push(network::owner(s, &live.account)?);
            }
        }
        if original == current {
            break;
        }
    }
    // An approval binds its original reviewer and their signing wallet.
    // Either can gain a different owner between approval and recheck.
    for who in [*id, founder, a.runner, a.previous, a.previous_wallet, a.recipient] {
        if who != ZERO32 {
            list.push(who);
            list.push(network::owner(s, &who)?)
        }
    }
    Ok(list)
}
fn permitted(m: &Seat, list: &[B32]) -> bool {
    !list.contains(&m.who) && !list.contains(&m.wallet)
}
fn page(s: &mut dyn StateWrite, cx: &Cx<'_>, f: &Form, env: &Env<'_>, mut a: Consent) -> Result<(), Fail> {
    require(a.status == OPEN, codes::ALREADY_EXISTS)?;
    a.spend(cx)?;
    let id = &f.champion;
    let excluded = conflicts(s, cx, f, &a)?;
    let end = a.scan.saturating_add(pool::PAGE).min(a.count);
    for j in a.scan..end {
        let m = pool::member(s, id, j)?;
        if !permitted(&m, &excluded) || pool::seat(s, env, id, &m.who, m.index)?.as_ref() != Some(&m) {
            continue;
        }
        let bytes = m.encode();
        a.roster = Abi::tagged("6529.AI.ChampionSeat.v1")
            .bytes32(&a.roster)
            .bytes32(&chain_tx::hash::keccak256(&bytes))
            .hash();
        write(s, &row(f, a.eligible), &bytes)?;
        a.eligible += 1;
    }
    a.scan = end;
    if end == a.count {
        require(a.eligible >= if f.source == wire::RECHECK { 2 } else { 1 }, 0x3119)?;
        a.epoch = cx.params.epochs.epoch_at(cx.block.time_ms).checked_add(1).ok_or_else(invariant)?;
        a.status = READY;
    }
    a.store(s, f)
}

fn offset(tag: &str, ctx: &B32, pos: u32, count: u32) -> Result<u32, Fail> {
    require(count > 0, WRONG)?;
    let n = u64::from(count);
    let threshold = n.wrapping_neg() % n;
    for i in 0..8u128 {
        let bytes = Abi::tagged(tag).bytes32(ctx).uint(pos.into()).uint(i).hash();
        let h = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| invariant())?);
        if h >= threshold {
            return Ok((h % n) as u32);
        }
    }
    Err(Fail::field(WRONG, 0))
}
fn draw(s: &dyn StateWrite, network: &B32, mix: &B32, a: &Consent, f: &Form) -> Result<(B32, Vec<Seat>), Fail> {
    let ctx = Abi::tagged("6529.AI.ChampionDraw.v1")
        .bytes32(network)
        .bytes32(&f.champion)
        .uint(f.source.into())
        .bytes32(&a.leaf)
        .bytes32(&scope(f))
        .bytes32(&a.roster)
        .bytes32(mix)
        .uint(a.eligible.into())
        .hash();
    require(offset("6529.AI.ChampionAudit.v1", &ctx, 0, 10_000)? < u32::from(a.rate), WRONG)?;
    let first = offset("6529.AI.ChampionSeat.v1", &ctx, 0, a.eligible)?;
    let mut indices = vec![first];
    if f.source == wire::RECHECK {
        let second = offset("6529.AI.ChampionSeat.v1", &ctx, 1, a.eligible - 1)?;
        indices.push(if second >= first { second + 1 } else { second })
    }
    let mut chosen = Vec::new();
    for i in indices {
        let raw = read(s, &row(f, i))?.ok_or_else(invariant)?;
        let m = Seat::decode(&raw)?;
        if chosen.iter().any(|old: &Seat| old.who == m.who || old.wallet == m.wallet || old.key == m.key) {
            return Err(invariant());
        }
        chosen.push(m)
    }
    Ok((ctx, chosen))
}

fn file(s: &mut dyn StateWrite, cx: &Cx<'_>, env: &Env<'_>, f: &Form, mut a: Consent) -> Result<(), Fail> {
    let r = f.report.as_ref().ok_or(Fail::field(codes::MALFORMED, 10))?;
    require(a.status == READY, codes::ALREADY_EXISTS)?;
    // A separate filer pays its own fee. Even a second wallet of the
    // originating payer cannot spend a cent beyond the original cap.
    if cx.header.principal == a.payer || cx.header.key_id == a.wallet {
        a.spend(cx)?
    }
    let now = cx.block.time_ms;
    require(cx.params.epochs.epoch_at(now) > a.epoch, 0x3120)?;
    let mix = randao::mix_of(s, a.epoch)?.filter(|m| *m != ZERO32).ok_or(Fail::field(WRONG, 5))?;
    let (ctx, chosen) = draw(s, &cx.params.network_id, &mix, &a, f)?;
    require(chosen.len() == r.signatures.len(), WRONG)?;
    let id = &f.champion;
    let excluded = conflicts(s, cx, f, &a)?;
    for (i, (m, sig)) in chosen.iter().zip(&r.signatures).enumerate() {
        require(m.who != a.payer && m.wallet != a.wallet, WRONG)?;
        require(permitted(m, &excluded) && pool::seat(s, env, id, &m.who, m.index)?.as_ref() == Some(m), WRONG)?;
        let message = r.message(&cx.params.network_id, cx.header.rule_version, f, &ctx, &m.who, i);
        cx.meter.add(chain_tx::work::ED25519_SIG_WORK)?;
        require(chain_tx::sig::verify_ed25519(&m.key, &message, sig).is_ok(), 0x3112)?;
    }
    let key = outcome(f, f.source);
    require(read(s, &key)?.is_none(), codes::ALREADY_EXISTS)?;
    let target = match (f.source, r.verdict) {
        (wire::WAKE, wire::REJECT | wire::BREACH) => Some((a.runner, ZERO32)),
        (wire::RECHECK, wire::REJECT) => Some((a.previous, a.previous_wallet)),
        (wire::PLANT, wire::APPROVE) => Some((chosen[0].who, chosen[0].wallet)),
        _ => None,
    };
    let mut result = vec![r.verdict];
    result.extend(chosen[0].who);
    result.extend(chosen[0].wallet);
    result.extend(a.ticket);
    result.extend(ctx);
    result.extend(r.reasons);
    result.extend(now.to_be_bytes());
    if let Some((named, account)) = target {
        let counted = KeyBuilder::new(RECORD).b32(id).u8(0).u64(a.number).u8(f.source).b32(&named).build();
        require(read(s, &counted)?.is_none(), codes::ALREADY_EXISTS)?;
        write(s, &counted, &a.ticket)?;
        for party in [named, account] {
            if party == ZERO32 {
                continue;
            }
            let k = subject(BAR, id, &party);
            if read(s, &k)?.is_none() {
                write(s, &k, &f.digest)?
            }
        }
        // From Rule 20 on the first chain, each distinct finding restarts
        // one period for this Champion. It gives no further spending consent.
        let all_findings = cx.params.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1 && cx.params.rules.version >= 20;
        if f.source == wire::WAKE || all_findings {
            let until = now.checked_add(30 * DAY).ok_or(Fail::field(codes::LIMIT, 0))?;
            write(s, &KeyBuilder::new(WATCH).b32(id).build(), &until.to_be_bytes())?;
        }
        if f.source == wire::WAKE && r.verdict == wire::BREACH {
            let pause = now.checked_add(7 * DAY).ok_or(Fail::field(codes::LIMIT, 0))?;
            write(s, &kind_key(id, a.kind), &pause.to_be_bytes())?;
        }
    }
    write(s, &key, &result)?;
    a.status = DONE;
    a.store(s, f)
}

fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, f: &Form) -> Result<(), Fail> {
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::WALLET_ONLY_OP, 0)) };
    let who = &cx.header.principal;
    let payer = typed::get::<Principal, _>(s, &keys::principal(who))?;
    require(
        payer.status == Principal::ACTIVE
            && payer.kind == Principal::PERSON
            && !payer.is_champion()
            && address_word(address) == cx.header.key_id
            && *address != [0; 20]
            && crate::money::bound_to(s, address)? == Some(*who)
            && cx.cosigners.is_empty()
            && cx.signer_key.is_none()
            && cx.signed.is_empty(),
        codes::KEY_NOT_BOUND,
    )?;
    let env = Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    if matches!(f.action, wire::JOIN | wire::LEAVE) {
        return pool::enrol(s, &env, &f.champion, who, f.key_index);
    }
    if f.action == wire::REQUEST {
        let mut a = consent(s, cx, f)?;
        write(s, &paid(f, who), &a.ticket)?;
        if a.status == READY {
            a.spend(cx)?;
            return a.store(s, f);
        }
        return page(s, cx, f, &env, a);
    }
    let mut a = Consent::load(s, f)?;
    require(matches!(a.status, OPEN | READY), codes::ALREADY_EXISTS)?;
    require(cx.block.time_ms < a.expires, 0x3120)?;
    if f.action == wire::REVOKE {
        require(*who == a.payer && cx.header.key_id == a.wallet, codes::KEY_NOT_BOUND)?;
        a.status = REVOKED;
        return a.store(s, f);
    }
    require(pool::head(s, &f.champion)? == (a.revision, a.count), codes::STALE_VERSION)?;
    let owner = typed::get::<Principal, _>(s, &keys::principal(&a.payer))?;
    require(
        owner.status == Principal::ACTIVE && !owner.is_champion() && network::owner(s, &a.wallet)? == a.payer,
        codes::KEY_NOT_BOUND,
    )?;
    if f.action == wire::NEXT {
        page(s, cx, f, &env, a)
    } else {
        file(s, cx, &env, f, a)
    }
}

// Point reads include missing records and repeated lookups. This layer is
// independent of Metered, which counts positive write growth including
// the full key, record header and per-leaf overhead.
struct Reads<'a> {
    inner: &'a mut dyn StateWrite,
    count: std::cell::Cell<u64>,
}
impl chain_state::StateView for Reads<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, chain_state::state::StateError> {
        self.count.set(self.count.get().saturating_add(1));
        self.inner.get(k)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<chain_state::state::Entries, chain_state::state::StateError> {
        Err(chain_state::state::StateError::RangeOnWitness)
    }
}
impl StateWrite for Reads<'_> {
    fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), chain_state::state::StateError> {
        self.inner.set(k, v)
    }
    fn delete(&mut self, k: &[u8]) -> Result<(), chain_state::state::StateError> {
        self.inner.delete(k)
    }
}
pub(crate) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, f: &Form) -> Result<(), Fail> {
    cx.meter.add(wire::command_work(f, cx.params.rules.prices()).ok_or_else(invariant)?)?;
    let mut reads = Reads { inner: s, count: std::cell::Cell::new(0) };
    let result = execute(&mut reads, cx, f);
    if matches!(result, Err(Fail::Stop(_))) {
        return result;
    }
    cx.meter.add(reads.count.get().saturating_mul(cx.params.rules.prices().read()))?;
    result
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(all(test, feature = "test-clock"))]
mod signed_wake;
