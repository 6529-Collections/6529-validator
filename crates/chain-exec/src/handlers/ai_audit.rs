//! AI audit panels and serving-key faults. Integers in the version 1
//! records are big endian. Model lists hold up to 64 sorted principals.
//! The proposed $fake6529 terms require one REP and a bond of at least
//! one base unit. They grant no authority over a successor currency.
use super::Cx;
use crate::{
    error::{ExecError, Fail},
    money,
    params::Env,
    signer::Signer,
    typed::{self, ModelEntry, Principal, RatingTotal},
};
use chain_state::{
    keys::{self, HolderKind},
    queue::{self, Item},
    records::{self, AccessError},
    state::{Overlay, StateView, StateWrite},
};
use chain_tx::{
    actions,
    ai_audit::{self as wire, Operation},
    codes,
    hash::{address_word, B32},
    ids::category_id,
    schema::Value,
    sig,
};

const AUDITOR: u16 = 0x1c20;
const LIST: u16 = 0x1c21;
const VERIFY: u16 = 0x1c22;
const LOCK: u16 = 0x1c23;
pub(crate) const ROUND: u16 = 0x0f39;
const DAY: u64 = 86_400_000;
const BAD: ExecError = ExecError::Invariant("invalid audit record");
// The registered schedule uses the audit and commitment object families
// and the 1C20..23 and 1C26..2B supplements.
// Previous schedules retain E140 through E14B in both key and record.
// Never fall back to an earlier record if the selected one is missing.
use chain_state::state::{Entries, StateError};

pub(crate) fn registered(r: &chain_tx::Rules) -> bool {
    actions::active(r) && r.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1
}

struct Scope {
    asset: B32,
    earlier: bool,
}
impl Scope {
    fn at(r: &chain_tx::Rules) -> Self {
        Self { asset: r.currency_asset, earlier: !registered(r) }
    }

    fn key(&self, key: &[u8]) -> Vec<u8> {
        if key.len() != 34 {
            return key.to_vec();
        }
        let family = u16::from_be_bytes([key[0], key[1]]);
        let earlier = match family {
            COMMIT => 0xe144,
            AUDIT => 0xe145,
            0x1c20..=0x1c23 | 0x1c26..=0x1c2b => 0xe140 + (family - 0x1c20),
            _ => return key.to_vec(),
        };
        let tag = if self.earlier { earlier } else { family };
        [&tag.to_be_bytes()[..], &self.asset, &key[2..]].concat()
    }
}

struct Book<'a, S: ?Sized> {
    inner: &'a mut S,
    scope: Scope,
}
impl<'a, S: ?Sized> Book<'a, S> {
    fn at(inner: &'a mut S, r: &chain_tx::Rules) -> Self {
        Self { inner, scope: Scope::at(r) }
    }
    fn earlier(inner: &'a mut S, asset: B32) -> Self {
        Self { inner, scope: Scope { asset, earlier: true } }
    }
}
impl<S: StateView + ?Sized> StateView for Book<'_, S> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let key = self.scope.key(k);
        let Some(mut value) = self.inner.get(&key)? else { return Ok(None) };
        if key.get(..2) != k.get(..2) {
            chain_state::state::check_entry(&key, Some(&value))?;
            value[..2].copy_from_slice(&k[..2]);
        }
        Ok(Some(value))
    }
    fn range_counted(&self, k: &[u8], count: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(k, count)
    }
}
impl<S: StateWrite + ?Sized> StateWrite for Book<'_, S> {
    fn set(&mut self, k: &[u8], mut v: Vec<u8>) -> Result<(), StateError> {
        let key = self.scope.key(k);
        if key.get(..2) != k.get(..2) {
            chain_state::state::check_entry(k, Some(&v))?;
            v[..2].copy_from_slice(&key[..2]);
        }
        crate::switch::preview::track(self.inner, &key)?;
        self.inner.set(&key, v)
    }
    fn delete(&mut self, k: &[u8]) -> Result<(), StateError> {
        self.inner.delete(&self.scope.key(k))
    }
}
/// Read a reservation from the earlier audit table.
pub fn verify_key_taken(s: &dyn StateView, k: &B32, asset: &B32) -> Result<bool, ExecError> {
    let scope = Scope { asset: *asset, earlier: true };
    Ok(s.get(&scope.key(&key(VERIFY, k))).map_err(AccessError::from)?.is_some())
}
pub fn verify_key_taken_at(s: &dyn StateView, k: &B32, r: &chain_tx::Rules) -> Result<bool, ExecError> {
    Ok(s.get(&Scope::at(r).key(&key(VERIFY, k))).map_err(AccessError::from)?.is_some())
}
fn key(f: u16, id: &B32) -> Vec<u8> {
    [&f.to_be_bytes()[..], id].concat()
}
fn read(s: &dyn StateView, f: u16, id: &B32) -> Result<Option<Vec<u8>>, ExecError> {
    let Some(v) = s.get(&key(f, id)).map_err(AccessError::from)? else { return Ok(None) };
    if !v.starts_with(&[f.to_be_bytes(), 1u16.to_be_bytes()].concat()) {
        return Err(BAD);
    }
    Ok(Some(v[4..].to_vec()))
}
fn write(s: &mut dyn StateWrite, f: u16, id: &B32, v: &[u8]) -> Result<(), ExecError> {
    s.set(&key(f, id), [&f.to_be_bytes()[..], &[0, 1], v].concat()).map_err(AccessError::from)?;
    Ok(())
}
fn clear(s: &mut dyn StateWrite, f: u16, id: &B32) -> Result<(), ExecError> {
    s.delete(&key(f, id)).map_err(AccessError::from)?;
    Ok(())
}
fn take<const N: usize>(v: &mut &[u8]) -> Result<[u8; N], ExecError> {
    let (a, b) = v.split_first_chunk::<N>().ok_or(BAD)?;
    *v = b;
    Ok(*a)
}
fn ids(mut v: &[u8], max: usize) -> Result<Vec<B32>, ExecError> {
    if v.len() > 32 * max {
        return Err(BAD);
    }
    let mut out = vec![];
    while !v.is_empty() {
        out.push(take(&mut v)?)
    }
    Ok(out)
}
fn key_reserved(s: &dyn StateView, k: &B32) -> Result<bool, ExecError> {
    Ok(read(s, VERIFY, k)?.is_some())
}
fn rep(s: &dyn StateView, p: &B32) -> Result<bool, ExecError> {
    let k = keys::rating_total(1, p, 1, &category_id("AI auditor"));
    Ok(typed::get::<RatingTotal, _>(s, &k)?.sum >= 1)
}
struct Auditor {
    verify: B32,
    exit: u64,
    models: Vec<B32>,
}
impl Auditor {
    fn get(s: &dyn StateView, p: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = read(s, AUDITOR, p)? else { return Ok(None) };
        let mut b = &v[..];
        let verify = take(&mut b)?;
        let exit = u64::from_be_bytes(take(&mut b)?);
        let models = ids(b, 32)?;
        if models.is_empty() != (exit != 0) {
            return Err(BAD);
        }
        Ok(Some(Self { verify, exit, models }))
    }
    fn put(&self, s: &mut dyn StateWrite, p: &B32) -> Result<(), ExecError> {
        write(s, AUDITOR, p, &[&self.verify[..], &self.exit.to_be_bytes(), &self.models.concat()].concat())
    }
}
fn list(s: &dyn StateView, m: &B32) -> Result<Vec<B32>, ExecError> {
    let v = ids(&read(s, LIST, m)?.unwrap_or_default(), 64)?;
    if !v.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(BAD);
    }
    Ok(v)
}
fn replace(s: &mut dyn StateWrite, p: &B32, old: &[B32], new: &[B32]) -> Result<(), Fail> {
    for m in old.iter().filter(|m| !new.contains(m)) {
        let mut v = list(s, m)?;
        v.remove(v.binary_search(p).map_err(|_| BAD)?);
        if v.is_empty() {
            clear(s, LIST, m)?
        } else {
            write(s, LIST, m, &v.concat())?
        }
    }
    for m in new {
        if typed::get::<ModelEntry, _>(s, &keys::model_entry(m))?.status != 1 {
            return Err(Fail::field(0x3004, 0));
        }
        if old.contains(m) {
            continue;
        }
        let mut v = list(s, m)?;
        if v.len() >= 64 {
            return Err(Fail::field(codes::FIELD_BOUND, 0));
        }
        let Err(i) = v.binary_search(p) else { return Err(BAD.into()) };
        v.insert(i, *p);
        write(s, LIST, m, &v.concat())?;
    }
    Ok(())
}
fn hold(s: &mut dyn StateWrite, p: &B32, asset: &B32, id: &B32, amount: u128) -> Result<(), Fail> {
    if money::balance(s, HolderKind::Principal, p, asset)? < amount {
        return Err(Fail::field(0x3019, 0));
    }
    if read(s, LOCK, id)?.is_some() {
        return Err(BAD.into());
    }
    money::debit(s, HolderKind::Principal, p, asset, amount)?;
    write(s, LOCK, id, &[&p[..], asset, &amount.to_be_bytes()].concat())?;
    Ok(())
}
fn refund(s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
    let v = read(s, LOCK, id)?.ok_or(BAD)?;
    let mut b = &v[..];
    let p = take(&mut b)?;
    let asset = take(&mut b)?;
    let amount = u128::from_be_bytes(take(&mut b)?);
    if !b.is_empty() {
        return Err(BAD);
    }
    money::credit(s, HolderKind::Principal, &p, &asset, amount)?;
    clear(s, LOCK, id)
}
fn schedule(s: &mut dyn StateWrite, id: &B32, now: u64, due: u64, round: u8, asset: &B32) -> Result<(), ExecError> {
    queue::add(
        s,
        queue::EXPIRY,
        now,
        Item { kind: ROUND, due_time: due, object_ref: *id, data: [&[round][..], asset].concat() },
    )?;
    Ok(())
}
pub fn item_cost(_it: &Item) -> u64 {
    500_000
}
fn enabled(r: &chain_tx::Rules) -> bool {
    actions::active(r) && r.held_money && r.currency_asset == chain_tx::ids::asset_fake6529()
}

// The earlier offline tests exercise individual operations outside a
// signed action clock. They cannot authorize a fault on the wire.
fn earlier_panel(r: &chain_tx::Rules) -> bool {
    #[cfg(test)]
    if r == &chain_tx::Rules::ai_preview([0; 32]) {
        return true;
    }
    r.private_full_19() || r.private_base_19()
}

pub(crate) fn retiring(r: &chain_tx::Rules) -> bool {
    super::ai_payments::request::retiring(r) && r.runs(wire::JOIN, 1) && !r.accepts_op(wire::JOIN, 1)
}

// Keep a spent marker after retiring the full record. An old pair
// must not collect a second reporter reward.
fn close_fault(s: &mut dyn StateWrite, it: &Item) -> Result<(), ExecError> {
    if let Some(record) = read(s, FAULT, &it.object_ref)? {
        if !record.is_empty() {
            if record.len() != 40 || record[32..] != it.due_time.to_be_bytes() {
                return Err(BAD);
            }
            write(s, FAULT, &it.object_ref, &[])?;
        }
    }
    Ok(())
}

// Only the retirement walk consumes old locks. Even a still-live panel
// cannot select another round, pay a winner or refund original currency.
fn retired_round(s: &mut dyn StateWrite, it: &Item) -> Result<(), ExecError> {
    let asset = chain_tx::ids::asset_fake6529();
    if it.data[1..] != asset {
        return Err(BAD);
    }
    let id = &it.object_ref;
    let book = Book { inner: s, scope: Scope { asset, earlier: false } };
    let kind = match it.data[0] {
        0 => Auditor::get(&book, id)?.map(|_| AUDITOR),
        1..=5 => Audit::get(&book, id)?.map(|_| AUDIT),
        6 => return close_fault(s, it),
        _ => return Err(BAD),
    };
    if let Some(family) = kind {
        crate::switch::preview::pending(s, family, id)?;
    }
    Ok(())
}

pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if it.kind != ROUND || it.data.len() != 33 || env.block.time_ms < it.due_time {
        return Err(BAD);
    }
    if retiring(env.params) {
        return retired_round(s, it);
    }
    if it.data[1..] != env.params.currency_asset {
        return Ok(());
    }
    let s = &mut Book::at(s, env.params);
    if it.data[0] == 6 {
        if !enabled(env.params) {
            return Err(BAD);
        }
        return close_fault(s, it);
    }
    if !enabled(env.params) && !earlier_panel(env.params) {
        return Err(BAD);
    }
    if it.data[0] != 0 {
        return deadline(s, it, env);
    }
    let p = &it.object_ref;
    let Some(a) = Auditor::get(s, p)? else { return Ok(()) };
    if a.exit == 0 || a.exit != it.due_time {
        return Ok(());
    }
    refund(s, p)?;
    clear(s, AUDITOR, p)?;
    clear(s, VERIFY, &a.verify)
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if enabled(cx.params) {
        if !actions::direct(code) || cx.header.rule_version != cx.params.rules.version {
            return Err(codes::Reject::new(codes::UNKNOWN_OP).into());
        }
    } else if code == actions::FAULT || !earlier_panel(cx.params) {
        return Err(codes::Reject::new(codes::UNKNOWN_OP).into());
    }
    if code == actions::FAULT {
        let bad = || fail(0x304b);
        let [Value::Uint(kind), Value::Bytes(a), Value::Bytes(x), Value::Bytes(b), Value::Bytes(y)] =
            body.as_struct().ok_or_else(bad)?
        else {
            return Err(bad());
        };
        let mut book = Book::at(s, cx.params);
        return submit_fault(
            &mut book,
            cx,
            u8::try_from(*kind).map_err(|_| bad())?,
            (a, x.as_slice().try_into().map_err(|_| bad())?),
            (b, y.as_slice().try_into().map_err(|_| bad())?),
        )
        .map(|_| ());
    }
    let op = wire::parse(code, body, cx.header)?;
    // The shared dispatcher reserves the operation's work.
    let mut o = Overlay::new(&*s);
    apply(&mut Book::at(&mut o, cx.params), cx, op)?;
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(AccessError::from)?;
    }
    Ok(())
}
fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, op: Operation) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let denied = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
    let Signer::Wallet { address } = cx.signer else { return Err(denied()) };
    let owner = typed::get::<Principal, _>(s, &keys::principal(p))?;
    if address_word(address) != cx.header.key_id
        || !owner.counts_as_active()
        || (!matches!(op, Operation::Update { .. } | Operation::Verdict(_)) && owner.anchor != *address)
    {
        return Err(denied());
    }
    let now = cx.block.time_ms;
    match op {
        Operation::Proof { receipt, sig } => proof(s, cx, &receipt, &sig)?,
        Operation::Respond(items) => {
            for item in items {
                respond(s, cx, item)?
            }
        }
        Operation::Register { model, index, id, cid } => register(s, cx, model, index, id, cid)?,
        Operation::Retire(index) => retire(s, cx, index)?,
        Operation::Challenge(id) => challenge(s, cx, id)?,
        Operation::Verdict(items) => {
            for item in items {
                verdict(s, cx, item)?
            }
        }
        Operation::Appeal(id) => appeal(s, cx, id)?,
        Operation::Join { verify, bond, models } => {
            if !rep(s, p)? {
                return Err(Fail::field(0x304e, 0));
            }
            if bond < 1 {
                return Err(Fail::field(0x3009, 2));
            }
            if !sig::is_enrollable_ed25519_key(&verify)
                || key_reserved(s, &verify)?
                || records::exists(s, &keys::serving_key_owner(&verify))?
            {
                return Err(Fail::field(0x3008, 1));
            }
            if Auditor::get(s, p)?.is_some() {
                return Err(Fail::field(codes::ALREADY_EXISTS, 0));
            }
            replace(s, p, &[], &models)?;
            hold(s, p, &cx.params.currency_asset, p, bond)?;
            write(s, VERIFY, &verify, p)?;
            Auditor { verify, exit: 0, models }.put(s, p)?;
        }
        Operation::Update { models, exit } => {
            let mut a = Auditor::get(s, p)?.filter(|a| a.exit == 0).ok_or(Fail::field(0x305c, 0))?;
            replace(s, p, &a.models, &models)?;
            a.models = models;
            if exit {
                a.exit = now.checked_add(15 * DAY).ok_or(BAD)?;
                schedule(s, p, now, a.exit, 0, &cx.params.currency_asset)?;
            }
            a.put(s, p)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::cx,
        params::{Block, Params},
    };
    use chain_state::State;
    use chain_tx::{header::TxHeader, rules::Rules, testing::SessionKey};
    const P: B32 = [1; 32];
    const MODEL: B32 = [2; 32];
    const W: [u8; 20] = [3; 20];
    #[test]
    fn the_panel_binds_the_network_proof_and_round_start() {
        use chain_tx::{
            envelope::domain_separator,
            hash::{keccak256, keccak256_parts},
            ids::NETWORK_ID_CHAIN_1,
        };

        let audit = [45; 32];
        let proof = [78; 32];
        let start = 1_800_000_000_123_u64;
        let mut time = [0; 32];
        time[24..].copy_from_slice(&start.to_be_bytes());
        let mut round = [0; 32];
        round[31] = 4;
        let mut vote = [0; 32];
        vote[31] = 5;
        let expected = |network: &B32, label: &[u8]| {
            let checks = keccak256_parts(&[&keccak256(label), network, &proof, &time]);
            let ty =
                keccak256(b"AiVerdict(bytes32 auditId,uint8 round,uint8 verdict,bytes32 proofHash,bytes32 checksHash)");
            let body = keccak256_parts(&[&ty, &audit, &round, &vote, &proof, &checks]);
            keccak256_parts(&[b"\x19\x01", &domain_separator(network), &body])
        };
        let first = &NETWORK_ID_CHAIN_1;
        let current = verdict_digest(first, &audit, 4, 5, &proof, start);
        assert_eq!(current, expected(first, b"6529.AI.PanelChecks.v1"));
        assert_ne!(current, expected(first, b"6529.AI.TestChecks.v1"));
        assert_ne!(current, verdict_digest(first, &audit, 4, 5, &proof, start + 1));
        assert_eq!(
            verdict_digest(&actions::NET, &audit, 4, 5, &proof, start),
            expected(&actions::NET, b"6529.AI.TestChecks.v1")
        );
    }

    fn header() -> TxHeader {
        TxHeader { key_type: 1, key_id: address_word(&W), principal: P, ..Default::default() }
    }
    fn setup(s: &mut dyn StateWrite) {
        typed::put(
            s,
            &keys::principal(&P),
            &Principal { status: Principal::ACTIVE, kind: 1, anchor: W, ..Default::default() },
        )
        .unwrap();
        typed::put(s, &keys::model_entry(&MODEL), &ModelEntry { status: 1, ..Default::default() }).unwrap();
    }
    fn reputation(s: &mut dyn StateWrite, p: &B32, sum: i128) {
        typed::put(s, &keys::rating_total(1, p, 1, &category_id("AI auditor")), &RatingTotal { sum, raters: 1 })
            .unwrap()
    }
    fn join(verify: B32) -> Value {
        Value::Struct(vec![Value::b32(&verify), Value::Uint(5), Value::List(vec![Value::b32(&MODEL)])])
    }
    #[test]
    fn bond_is_locked_until_the_exit_item_and_no_longer() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        setup(&mut s);
        let verify = SessionKey::from_seed(&[7; 8]).public_key();
        let b = join(verify);
        assert_eq!(run(&mut s, &c, wire::JOIN, &b), Err(Fail::field(0x304e, 0)));
        reputation(&mut s, &P, 1);
        let before = s.inner.diff().clone();
        assert_eq!(run(&mut s, &c, wire::JOIN, &b), Err(Fail::field(0x3019, 0)));
        assert_eq!(s.inner.diff(), &before);
        money::credit(&mut s, HolderKind::Principal, &P, &params.currency_asset, 5).unwrap();
        let funds = |s: &dyn StateView| money::balance(s, HolderKind::Principal, &P, &params.currency_asset).unwrap();
        run(&mut s, &c, wire::JOIN, &b).unwrap();
        assert_eq!(list(&s, &MODEL).unwrap(), [P]);
        assert!(key_reserved(&s, &verify).unwrap());
        assert_eq!(funds(&s), 0);
        assert_eq!(run(&mut s, &c, wire::JOIN, &b), Err(Fail::field(0x3008, 1)));
        let invalid = Value::Struct(vec![Value::List(vec![Value::b32(&[9; 32])]), Value::Uint(0)]);
        assert_eq!(run(&mut s, &c, wire::UPDATE, &invalid), Err(Fail::field(0x3004, 0)));
        assert_eq!(list(&s, &MODEL).unwrap(), [P]);
        let exit = Value::Struct(vec![Value::List(vec![]), Value::Uint(1)]);
        run(&mut s, &c, wire::UPDATE, &exit).unwrap();
        assert!(list(&s, &MODEL).unwrap().is_empty());
        assert_eq!(run(&mut s, &c, wire::UPDATE, &exit), Err(Fail::field(0x305c, 0)));
        let due = c.block.time_ms + 15 * DAY;
        assert!(queue::next_due(&mut s, queue::EXPIRY, due - 1).unwrap().is_none());
        let (_, _, it) = queue::next_due(&mut s, queue::EXPIRY, due + queue::BUCKET_MS).unwrap().unwrap();
        let env = Env {
            block: Block { height: 2, time_ms: due + queue::BUCKET_MS },
            params: &params,
            tdh: c.tdh,
            entry_ordinal: c.entry_ordinal,
        };
        assert_eq!(funds(&s), 0);
        let mut next = Rules::ai_preview([0; 32]);
        next.currency_asset = [0x99; 32];
        let next = Params::lone(next);
        assert!(!verify_key_taken(&s, &verify, &next.currency_asset).unwrap());
        let before = s.inner.diff().clone();
        run_item(&mut s, &it, &Env { block: env.block, params: &next, tdh: c.tdh, entry_ordinal: c.entry_ordinal })
            .unwrap();
        assert_eq!(s.inner.diff(), &before);
        run_item(&mut s, &it, &env).unwrap();
        run_item(&mut s, &it, &env).unwrap();
        assert_eq!(funds(&s), 5);
        assert!(!key_reserved(&s, &verify).unwrap());
    }
    #[test]
    fn anchor_and_unreserved_key_are_required() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        setup(&mut s);
        reputation(&mut s, &P, 1);
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        for signer in
            [Signer::Wallet { address: [4; 20] }, Signer::PreIdentity { address: W }, Signer::Member { address: W }]
        {
            assert_eq!(
                run(&mut s, &cx(&h, &signer, &params), wire::JOIN, &join([0; 32])),
                Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0))
            );
        }
        assert_eq!(
            run(&mut s, &cx(&h, &Signer::Wallet { address: W }, &params), wire::JOIN, &join([0; 32])),
            Err(Fail::field(0x3008, 1))
        );
    }
    const C: B32 = [0x51; 32];
    fn at<'a>(c: &Cx<'a>, b: &'a Block) -> Cx<'a> {
        Cx { block: b, ..cx(c.header, c.signer, c.params) }
    }
    fn fixture(s: &mut dyn StateWrite, c: &Cx<'_>, count: u8) {
        setup(s);
        let a = chain_tx::ai_models::AuditRef {
            int_files_root: [1; 32],
            int_spec_sha256: [2; 32],
            intref_build: [3; 32],
            commit_scheme: 1,
            prover_config_root: [4; 32],
            max_context: 1024,
            decode_modes: 1,
            proof_kinds: vec![1],
        };
        typed::put(s, &keys::model_entry(&MODEL), &ModelEntry { status: 1, audit_ref: vec![a], ..Default::default() })
            .unwrap();
        let provider = c.header.key_id;
        typed::put(s, &keys::provider(&provider), &typed::Provider { status: 1, version: 1, ..Default::default() })
            .unwrap();
        put_bond(
            s,
            &provider,
            &c.params.currency_asset,
            &super::super::ai_payments::Bond { bond: 100, bond_required: 100, status: 1, ..Default::default() },
        )
        .unwrap();
        money::credit(s, HolderKind::Bond, &provider, &c.params.currency_asset, 100).unwrap();
        money::credit(s, HolderKind::Principal, &P, &c.params.currency_asset, 200).unwrap();
        for i in 10..10 + count {
            let p = [i; 32];
            let address = [i; 20];
            let h = TxHeader { key_id: address_word(&address), principal: p, ..header() };
            let signer = Signer::Wallet { address };
            typed::put(
                s,
                &keys::principal(&p),
                &Principal { kind: 1, status: 1, anchor: address, ..Default::default() },
            )
            .unwrap();
            reputation(s, &p, 1);
            money::credit(s, HolderKind::Principal, &p, &c.params.currency_asset, 5).unwrap();
            run(s, &cx(&h, &signer, c.params), wire::JOIN, &join(SessionKey::from_seed(&p).public_key())).unwrap();
        }
    }
    fn registration() -> Value {
        let mut cid = vec![1, 0x55, 0x12, 32];
        cid.extend([9; 32]);
        Value::Struct(vec![Value::b32(&MODEL), Value::Uint(2), Value::b32(&C), Value::Bytes(cid)])
    }
    fn ballots(s: &mut dyn StateWrite, c: &Cx<'_>, vote: u8) -> (Block, Value) {
        votes_for(s, c, vote, audit_id(&C), C)
    }
    fn votes_for(s: &mut dyn StateWrite, c: &Cx<'_>, vote: u8, id: B32, hash: B32) -> (Block, Value) {
        let a = Audit::get(s, &id).unwrap().unwrap();
        let epoch = c.params.epochs.epoch_at(a.start) + 2;
        chain_state::randao::block_end(s, epoch, &[42; 32], epoch).unwrap();
        let b = Block { time_ms: a.start + if a.proof { DAY / 4 } else { DAY }, height: 27 };
        let panel = panel(s, &a, c.params, c.tdh, b.time_ms).unwrap();
        let n = if a.round == 4 { 15 } else { 5 };
        assert!(panel.len() >= n);
        let msg = verdict_digest(&c.params.rules.network_id, &id, a.round, vote, &hash, a.start);
        let signatures =
            panel[..n].iter().map(|p| Value::Bytes(SessionKey::from_seed(p).sign(&msg).to_vec())).collect();
        let item = Value::Struct(vec![
            Value::b32(&id),
            Value::Uint(a.round.into()),
            Value::List(vec![Value::Uint(vote.into()); n]),
            Value::Uint((1 << n) - 1),
            Value::List(signatures),
        ]);
        (b, Value::Struct(vec![Value::List(vec![item])]))
    }
    fn expire(s: &mut dyn StateWrite, c: &Cx<'_>) -> u64 {
        let id = audit_id(&C);
        let a = Audit::get(s, &id).unwrap().unwrap();
        let env = Env {
            block: Block { time_ms: a.due, height: 29 },
            params: c.params,
            tdh: c.tdh,
            entry_ordinal: c.entry_ordinal,
        };
        let it = Item {
            kind: ROUND,
            due_time: a.due,
            object_ref: id,
            data: [&[a.round][..], &c.params.currency_asset].concat(),
        };
        run_item(s, &it, &env).unwrap();
        run_item(s, &it, &env).unwrap();
        a.due
    }
    #[test]
    fn commitment_check_appeal_retire_and_challenge() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        fixture(&mut s, &c, 35);
        let status = |s: &dyn StateView| Commitment::get(s, &C, false).unwrap().unwrap().status;
        let op = registration();
        run(&mut s, &c, wire::REGISTER, &op).unwrap();
        assert_eq!(run(&mut s, &c, wire::REGISTER, &op), Err(fail(0x304f)));
        let r = Value::Struct(vec![Value::Uint(2)]);
        assert_eq!(run(&mut s, &c, wire::RETIRE, &r), Err(fail(0x304d)));
        let (b, valid) = ballots(&mut s, &c, 5);
        let mut altered = valid.clone();
        if let Value::Struct(f) = &mut altered {
            if let Value::List(items) = &mut f[0] {
                if let Value::Struct(fields) = &mut items[0] {
                    fields[2] = Value::List(vec![Value::Uint(4); 5])
                }
            }
        }
        let before = s.inner.diff().clone();
        assert_eq!(run(&mut s, &at(&c, &b), wire::VERDICT, &altered), Err(fail(0x3046)));
        assert_eq!(s.inner.diff(), &before);
        run(&mut s, &at(&c, &b), wire::VERDICT, &valid).unwrap();
        assert_eq!(status(&s), PENDING);
        assert_eq!(run(&mut s, &at(&c, &b), wire::VERDICT, &valid), Err(fail(0x3045)));
        let appeal = Value::Struct(vec![Value::b32(&audit_id(&C))]);
        run(&mut s, &at(&c, &b), wire::APPEAL, &appeal).unwrap();
        assert_eq!(run(&mut s, &at(&c, &b), wire::APPEAL, &appeal), Err(fail(0x304a)));
        let (b, valid) = ballots(&mut s, &c, 4);
        run(&mut s, &at(&c, &b), wire::VERDICT, &valid).unwrap();
        assert_eq!(status(&s), ATTESTED);
        run(&mut s, &at(&c, &b), wire::RETIRE, &r).unwrap();
        assert_eq!(status(&s), RETIRED);
        let challenge = Value::Struct(vec![Value::Uint(3), Value::Bytes(vec![]), Value::Bytes(vec![]), Value::b32(&C)]);
        let late = Block { time_ms: b.time_ms + 30 * DAY, ..b };
        assert_eq!(run(&mut s, &at(&c, &late), wire::CHALLENGE, &challenge), Err(fail(0x304d)));
        let challenger = [8; 32];
        let addr = [8; 20];
        let head = TxHeader { principal: challenger, key_id: address_word(&addr), ..header() };
        let other = Signer::Wallet { address: addr };
        typed::put(
            &mut s,
            &keys::principal(&challenger),
            &Principal { kind: 1, status: 1, anchor: addr, ..Default::default() },
        )
        .unwrap();
        money::credit(&mut s, HolderKind::Principal, &challenger, &params.currency_asset, 30).unwrap();
        let other_cx = at(&cx(&head, &other, &params), &b);
        run(&mut s, &other_cx, wire::CHALLENGE, &challenge).unwrap();
        assert_eq!(run(&mut s, &other_cx, wire::CHALLENGE, &challenge), Err(fail(0x3044)));
        let (b, valid) = ballots(&mut s, &c, 5);
        let mut mismatch = Overlay::new(&s);
        money::debit(&mut mismatch, HolderKind::Bond, &h.key_id, &params.currency_asset, 1).unwrap();
        let before = mismatch.diff().clone();
        assert_eq!(run(&mut mismatch, &at(&c, &b), wire::VERDICT, &valid), Err(Fail::Stop(BAD)));
        assert_eq!(mismatch.diff(), &before);
        run(&mut s, &at(&c, &b), wire::VERDICT, &valid).unwrap();
        assert_eq!(status(&s), REJECTED);
        let provider = bond(&s, &h.key_id, &params.currency_asset).unwrap();
        assert_eq!((provider.open_audits, provider.bond, provider.status), (0, 50, 3));
        assert_eq!(money::balance(&s, HolderKind::Bond, &h.key_id, &params.currency_asset).unwrap(), 50);
        assert_eq!(money::balance(&s, HolderKind::Principal, &challenger, &params.currency_asset).unwrap(), 55);
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, &params.currency_asset).unwrap(), 199);
        assert_eq!(read(&s, POOL, &params.currency_asset).unwrap().unwrap(), 26u128.to_be_bytes());
    }
    #[test]
    fn insufficient_list_then_no_quorum_releases_the_deposit() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        fixture(&mut s, &c, 28);
        reputation(&mut s, &[10; 32], 0);
        assert_eq!(run(&mut s, &c, wire::REGISTER, &registration()), Err(fail(0x3050)));
        reputation(&mut s, &[10; 32], 1);
        run(&mut s, &c, wire::REGISTER, &registration()).unwrap();
        for r in 1..=4 {
            assert_eq!(Audit::get(&s, &audit_id(&C)).unwrap().unwrap().round, r);
            expire(&mut s, &c);
        }
        assert_eq!(bond(&s, &h.key_id, &params.currency_asset).unwrap().open_audits, 0);
        assert!(Audit::get(&s, &audit_id(&C)).unwrap().is_none());
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, &params.currency_asset).unwrap(), 199);
    }
    fn receipt(s: &mut dyn StateWrite, c: &Cx<'_>, salt: u8) -> (Vec<u8>, [u8; 64], B32) {
        use chain_tx::schema::Ty;
        let k = SessionKey::from_seed(&[11, 56]);
        typed::put(
            s,
            &keys::serving_key(&c.header.key_id, 0),
            &typed::ServingKey { public_key: k.public_key(), active_from: 1, retired_at: 0 },
        )
        .unwrap();
        typed::put(s, &keys::address_binding(&W), &typed::AddressBinding { principal_id: P, ..Default::default() })
            .unwrap();
        let reg = wire::signed_types();
        let mut v: Vec<Value> = reg
            .fields("AiReceipt")
            .unwrap()
            .iter()
            .map(|(_, t)| match t {
                Ty::BytesN(_) => Value::b32(&ZERO32),
                _ => Value::Uint(0),
            })
            .collect();
        v[0] = Value::Uint(1);
        v[1] = Value::b32(&c.header.key_id);
        v[3] = Value::Uint((c.block.time_ms / (DAY / 24) - 1).into());
        v[8] = Value::b32(&MODEL);
        v[9] = Value::Uint(2);
        v[17] = Value::b32(&[salt; 32]);
        v[18] = Value::Uint(4);
        v[19] = Value::Uint(3);
        v[27] = Value::Uint(1);
        let v = Value::Struct(v);
        let bytes = reg.encode_vec(&Ty::Struct("AiReceipt"), &v).unwrap();
        let hash = wire::digest(&c.params.rules.network_id, &reg.hash_struct("AiReceipt", &v).unwrap());
        (bytes, k.sign(&hash), derived_id(&hash, 1, 0x1207))
    }
    #[test]
    fn signed_receipt_proof_response_and_substantive_reversal() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        fixture(&mut s, &c, 35);
        let (r, sig, id) = receipt(&mut s, &c, 8);
        let challenge = |sig: [u8; 64]| {
            Value::Struct(vec![
                Value::Uint(1),
                Value::Bytes(r.clone()),
                Value::Bytes(sig.to_vec()),
                Value::b32(&ZERO32),
            ])
        };
        assert_eq!(run(&mut s, &c, wire::CHALLENGE, &challenge([0; 64])), Err(fail(0x3043)));
        let later = Block { height: 20, time_ms: c.block.time_ms + 7 * DAY };
        assert_eq!(run(&mut s, &at(&c, &later), wire::CHALLENGE, &challenge(sig)), Err(fail(0x3048)));
        run(&mut s, &c, wire::CHALLENGE, &challenge(sig)).unwrap();
        let mut cid = vec![1, 0x55, 0x12, 32];
        cid.extend([9; 32]);
        let hash = [90; 32];
        let item = Value::Struct(vec![
            Value::b32(&id),
            Value::Uint(1),
            Value::Uint(2),
            Value::b32(&hash),
            Value::Bytes(cid.clone()),
            Value::Bytes(vec![]),
        ]);
        let batch = |n| Value::Struct(vec![Value::List(vec![item.clone(); n])]);
        assert_eq!(run(&mut s, &c, wire::RESPONSE, &batch(1)), Err(fail(0x304d)));
        let active =
            Commitment { provider: h.key_id, owner: P, model: MODEL, index: 2, status: ATTESTED, changed: 1, cid };
        active.put(&mut s, &C, false).unwrap();
        write(&mut s, INDEX, &index_id(&h.key_id, 2), &C).unwrap();
        let before = s.inner.diff().clone();
        assert_eq!(run(&mut s, &c, wire::RESPONSE, &batch(2)), Err(fail(0x3041)));
        assert_eq!(s.inner.diff(), &before);
        run(&mut s, &c, wire::RESPONSE, &batch(1)).unwrap();
        let (b, valid) = votes_for(&mut s, &c, 1, id, hash);
        run(&mut s, &at(&c, &b), wire::VERDICT, &valid).unwrap();
        let winners = ids(&read(&s, WINNERS, &id).unwrap().unwrap(), 7).unwrap();
        assert_eq!(winners.len(), 5);
        run(&mut s, &at(&c, &b), wire::APPEAL, &Value::Struct(vec![Value::b32(&id)])).unwrap();
        let (b, valid) = votes_for(&mut s, &c, 2, id, hash);
        run(&mut s, &at(&c, &b), wire::VERDICT, &valid).unwrap();
        assert!(Audit::get(&s, &id).unwrap().is_none());
        assert_eq!(bond(&s, &h.key_id, &params.currency_asset).unwrap().bond, 75);
        for p in winners {
            assert_eq!(misses(&s, &p).unwrap().0, b.time_ms + 90 * DAY);
            assert_eq!(&read(&s, LOCK, &p).unwrap().unwrap()[64..], &4u128.to_be_bytes());
        }
        assert_eq!(run(&mut s, &at(&c, &b), wire::CHALLENGE, &challenge(sig)), Err(fail(0x3044)));
    }
    #[test]
    fn test_tdh_draw_limits_are_inclusive_at_the_reference() {
        assert!(!accept(0, 0));
        assert!(accept(100, u64::MAX));
        assert!(accept(50, (1u64 << 63) - 1));
        assert!(!accept(50, 1u64 << 63));
    }
    #[test]
    fn signed_conflict_order_is_irrelevant_and_cannot_be_paid_twice() {
        let base = State::new();
        let mut overlay = Overlay::new(&base);
        let mut s = Book::at(&mut overlay, &Rules::ai_preview([0; 32]));
        let params = Params::lone(Rules::ai_preview([0; 32]));
        let h = header();
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        fixture(&mut s, &c, 0);
        let (x, a, _) = receipt(&mut s, &c, 1);
        let (y, b, _) = receipt(&mut s, &c, 2);
        assert_eq!(submit_fault(&mut s, &c, 1, (&x, &a), (&x, &a)), Err(fail(0x304b)));
        assert_eq!(submit_fault(&mut s, &c, 1, (&x, &a), (&y, &a)), Err(fail(0x304b)));
        submit_fault(&mut s, &c, 1, (&x, &a), (&y, &b)).unwrap();
        assert_eq!(submit_fault(&mut s, &c, 1, (&y, &b), (&x, &a)), Err(fail(0x304c)));
        assert_eq!(bond(&s, &h.key_id, &params.currency_asset).unwrap().bond, 50);
        assert!(wire::fields(0x1034).is_none());
    }
    #[test]
    fn a_paid_fault_requires_active_rules_and_matching_custody() {
        let mut s = State::new();
        let params = Params::lone(actions::rules(&actions::clock_genesis()));
        let h = TxHeader { rule_version: params.rules.version, ..header() };
        let signer = Signer::Wallet { address: W };
        let c = cx(&h, &signer, &params);
        fixture(&mut s, &c, 0);
        let (x, a, _) = receipt(&mut s, &c, 1);
        let (y, b, _) = receipt(&mut s, &c, 2);
        let pair = Value::Struct(vec![
            Value::Uint(1),
            Value::Bytes(x),
            Value::Bytes(a.to_vec()),
            Value::Bytes(y),
            Value::Bytes(b.to_vec()),
        ]);
        let asset = &params.currency_asset;
        let before = s.roots();
        let unknown = Err(Fail::Rule(codes::Reject::new(codes::UNKNOWN_OP)));
        let mut unsupported = params.clone();
        unsupported.rules.currency_asset = chain_tx::ids::asset_6529();
        assert_eq!(run(&mut s, &cx(&h, &signer, &unsupported), actions::FAULT, &pair), unknown);
        let old = TxHeader { rule_version: h.rule_version - 1, ..h.clone() };
        assert_eq!(run(&mut s, &cx(&old, &signer, &params), actions::FAULT, &pair), unknown);
        assert_eq!(run(&mut s, &c, wire::APPEAL, &pair), unknown);
        assert_eq!(s.roots(), before);
        let mut mismatch = s.copy_full();
        money::debit(&mut mismatch, HolderKind::Bond, &h.key_id, asset, 1).unwrap();
        let before = mismatch.roots();
        assert_eq!(run(&mut mismatch, &c, actions::FAULT, &pair), Err(Fail::Stop(BAD)));
        assert_eq!(mismatch.roots(), before);

        run(&mut s, &c, actions::FAULT, &pair).unwrap();
        assert_eq!(bond(&s, &h.key_id, asset).unwrap().bond, 50);
        assert_eq!(money::balance(&s, HolderKind::Bond, &h.key_id, asset).unwrap(), 50);
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, asset).unwrap(), 225);
        assert_eq!(read(&Book::earlier(&mut s, *asset), POOL, asset).unwrap().unwrap(), 25u128.to_be_bytes());
        let due = c.block.time_ms + 400 * DAY;
        let bucket_end = (due / queue::BUCKET_MS + 1) * queue::BUCKET_MS;
        assert!(queue::next_due(&mut s, queue::EXPIRY, bucket_end - 1).unwrap().is_none());
        let (_, _, it) = queue::next_due(&mut s, queue::EXPIRY, bucket_end).unwrap().unwrap();
        assert_eq!((it.due_time, it.data[0]), (due, 6));
        let env = Env {
            block: Block { time_ms: bucket_end, height: 11 },
            params: &params,
            tdh: c.tdh,
            entry_ordinal: c.entry_ordinal,
        };
        let mut altered = it.clone();
        altered.due_time -= 1;
        let before = s.roots();
        assert_eq!(run_item(&mut s, &altered, &env), Err(BAD));
        assert_eq!(s.roots(), before);
        run_item(&mut s, &it, &env).unwrap();
        assert_eq!(read(&s, FAULT, &it.object_ref).unwrap(), Some(vec![]));
        let before = s.roots();
        run_item(&mut s, &it, &env).unwrap();
        assert_eq!(run(&mut s, &at(&c, &env.block), actions::FAULT, &pair), Err(fail(0x304c)));
        assert_eq!(s.roots(), before);
    }
    // The anchor operation is reserved. These fixtures test receipt and
    // batch paths without declaring new on-chain root classes.
    #[cfg(test)]
    mod inclusion {
        use super::*;
        use chain_tx::hash::{keccak256, keccak256_parts, tag};
        const RECEIPTS: &str = "6529.AI.TestReceipts.v1";
        const BATCH: &str = "6529.AI.TestHours.v1";
        fn root(class: &str, mut hash: B32, mut index: u32, count: u32, path: &[B32]) -> Option<B32> {
            if index >= count || path.len() > 32 {
                return None;
            }
            let mut n = count;
            let mut nodes = path.iter();
            let node = tag("6529.MerkleNode.v1");
            while n > 1 {
                if index % 2 == 1 {
                    hash = keccak256_parts(&[&node, nodes.next()?, &hash])
                } else if index + 1 < n {
                    hash = keccak256_parts(&[&node, &hash, nodes.next()?])
                }
                index /= 2;
                n = n.div_ceil(2);
            }
            if nodes.next().is_some() {
                return None;
            }
            Some(Abi::tagged(class).uint(count.into()).bytes32(&hash).hash())
        }
        struct Path<'a> {
            leaf: &'a [u8],
            sig: &'a [u8; 64],
            receipt_path: &'a [B32],
            poster: B32,
            index: u32,
            batch_path: &'a [B32],
        }
        fn verify(
            s: &dyn StateView,
            c: &Cx<'_>,
            receipt: &wire::Evidence,
            sig_hash: B32,
            path: Path<'_>,
        ) -> Result<(), Fail> {
            let bad = fail(0x3043);
            let e = signed_object(s, c, 2, path.leaf, path.sig, 0x3043)?;
            if (e.provider, e.key, e.hour) != (receipt.provider, receipt.key, receipt.hour) {
                return Err(bad);
            }
            let reg = wire::signed_types();
            let mut reader = chain_tx::schema::Reader::new(path.leaf);
            let v = reg.decode(&chain_tx::schema::Ty::Struct("AiHourLeaf"), &mut reader).map_err(|_| fail(0x3043))?;
            let f = v.as_struct().ok_or(BAD)?;
            let count = f[3].as_uint().ok_or(BAD)? as u32;
            let expected = f[4].as_b32().ok_or(BAD)?;
            let hash = Abi::tagged("6529.AI.ReceiptLeaf.v1").bytes32(&receipt.digest).bytes32(&sig_hash).hash();
            if root(RECEIPTS, hash, receipt.index, count, path.receipt_path) != Some(expected) {
                return Err(bad);
            }
            let own = path.poster == ZERO32;
            let (poster, key) = if own { (e.provider, e.key) } else { (path.poster, u16::MAX) };
            let (committed, n, t) = anchor(s, 1, e.hour, &poster, key)?.ok_or(fail(0x3043))?;
            if t > c.block.time_ms || c.block.time_ms - t >= 30 * DAY {
                return Err(bad);
            }
            if own {
                if committed != expected || n != 1 || path.index != 0 || !path.batch_path.is_empty() {
                    return Err(bad);
                }
            } else {
                let h = Abi::tagged("6529.AI.HourLeaf.v1").bytes32(&e.digest).bytes32(&keccak256(path.sig)).hash();
                if root(BATCH, h, path.index, n, path.batch_path) != Some(committed) {
                    return Err(bad);
                }
            }
            Ok(())
        }
        #[test]
        fn odd_sized_lists_bind_leaf_position_and_every_sibling() {
            use chain_tx::hash::list_root;
            let a = [1; 32];
            let b = [2; 32];
            let c = [3; 32];
            let node = keccak256_parts(&[&tag("6529.MerkleNode.v1"), &a, &b]);
            let expected = list_root(BATCH, &[a, b, c]);
            assert_eq!(root(BATCH, a, 0, 3, &[b, c]), Some(expected));
            assert_eq!(root(BATCH, c, 2, 3, &[node]), Some(expected));
            assert_eq!(root(BATCH, c, 3, 3, &[node]), None);
            assert_eq!(root(BATCH, c, 2, 3, &[node, b]), None);
            assert_eq!(root(BATCH, c, 2, 3, &[]), None);
        }
        #[test]
        fn provider_hour_and_batched_anchor_both_bind_the_signature_hash() {
            use crate::{handlers::testkit::cx, params::Params};
            use chain_tx::{hash::list_root, rules::Rules, schema::Ty, testing::SessionKey};
            let base = chain_state::State::new();
            let mut overlay = Overlay::new(&base);
            let params = Params::lone(Rules::ai_preview([0; 32]));
            let mut s = Book::at(&mut overlay, &params);
            let h = header();
            let signer = Signer::Wallet { address: W };
            let c = cx(&h, &signer, &params);
            fixture(&mut s, &c, 0);
            let (body, sig, _) = receipt(&mut s, &c, 9);
            let e = signed_object(&s, &c, 1, &body, &sig, 0x3043).unwrap();
            let leaf_hash = Abi::tagged("6529.AI.ReceiptLeaf.v1").bytes32(&e.digest).bytes32(&keccak256(&sig)).hash();
            let receipts = list_root(RECEIPTS, &[leaf_hash]);
            let reg = wire::signed_types();
            let signed = |root: B32| {
                let val = Value::Struct(vec![
                    Value::b32(&e.provider),
                    Value::Uint(e.key.into()),
                    Value::Uint(e.hour.into()),
                    Value::Uint(1),
                    Value::b32(&root),
                    Value::Uint(0),
                ]);
                let bytes = reg.encode_vec(&Ty::Struct("AiHourLeaf"), &val).unwrap();
                let digest = wire::digest(&c.params.rules.network_id, &reg.hash_struct("AiHourLeaf", &val).unwrap());
                let signature = SessionKey::from_seed(&[11, 56]).sign(&digest);
                (bytes, digest, signature)
            };
            let (leaf, digest, signature) = signed(receipts);
            anchor_fixture(&mut s, 1, e.hour, &e.provider, e.key, (receipts, 1, c.block.time_ms)).unwrap();
            let path =
                |poster| Path { leaf: &leaf, sig: &signature, receipt_path: &[], poster, index: 0, batch_path: &[] };
            verify(&s, &c, &e, keccak256(&sig), path(ZERO32)).unwrap();
            assert_eq!(verify(&s, &c, &e, ZERO32, path(ZERO32)), Err(fail(0x3043)));
            let hash = Abi::tagged("6529.AI.HourLeaf.v1").bytes32(&digest).bytes32(&keccak256(&signature)).hash();
            let poster = [31; 32];
            anchor_fixture(&mut s, 1, e.hour, &poster, u16::MAX, (list_root(BATCH, &[hash]), 1, c.block.time_ms))
                .unwrap();
            verify(&s, &c, &e, keccak256(&sig), path(poster)).unwrap();
            assert_eq!(verify(&s, &c, &e, keccak256(&sig), path([32; 32])), Err(fail(0x3043)));
            let (other, _, sig2) = signed([5; 32]);
            submit_fault(&mut s, &c, 2, (&leaf, &signature), (&other, &sig2)).unwrap();
            assert_eq!(submit_fault(&mut s, &c, 2, (&other, &sig2), (&leaf, &signature)), Err(fail(0x304c)));
        }
    }
}

use super::ai_payments::{bond, put_bond, Bond};
use chain_tx::{
    hash::{Abi, ZERO32},
    ids::derived_id,
};
const COMMIT: u16 = 0x120d;
const AUDIT: u16 = 0x1207;
const INDEX: u16 = 0x1c26;
const POOL: u16 = 0x1c27;
const MISSES: u16 = 0x1c28;
const PENDING: u8 = 1;
const ATTESTED: u8 = 2;
const RETIRED: u8 = 3;
const REJECTED: u8 = 4;
// Proposed amounts in $fake6529 base units. Fees stay in the asset's
// audit pool. The separate appeal deposit applies only to older tests.
const FEE: u128 = 1;
const DEPOSIT: u128 = 10;
const CHALLENGE_STAKE: u128 = 30;
const APPEAL_STAKE: u128 = 50;
fn index_id(provider: &B32, index: u16) -> B32 {
    derived_id(provider, index.into(), COMMIT)
}
fn audit_id(id: &B32) -> B32 {
    derived_id(id, 2, AUDIT)
}
fn appeal_id(a: &B32) -> B32 {
    derived_id(a, 1, 14)
}
fn fail(code: u16) -> Fail {
    Fail::field(code, 0)
}
struct Commitment {
    provider: B32,
    owner: B32,
    model: B32,
    index: u16,
    status: u8,
    changed: u64,
    cid: Vec<u8>,
}
impl Commitment {
    // A signed commitment ID names the content. The object ID binds the
    // provider and index. On the registered schedule 120D holds the object
    // and 1C26 resolves its content ID back to that exact position.
    fn get(s: &dyn StateView, id: &B32, by_position: bool) -> Result<Option<Self>, ExecError> {
        if by_position {
            let Some(v) = read(s, INDEX, id)? else { return Ok(None) };
            let pos = v.try_into().map_err(|_| BAD)?;
            let (content, row) = Self::position(s, &pos)?.ok_or(BAD)?;
            if content != *id {
                return Err(BAD);
            }
            return Ok(Some(row));
        }
        read(s, COMMIT, id)?.map(|v| Self::decode(&v)).transpose()
    }
    fn position(s: &dyn StateView, pos: &B32) -> Result<Option<(B32, Self)>, ExecError> {
        let Some(v) = read(s, COMMIT, pos)? else { return Ok(None) };
        let mut b = &v[..];
        let id = take(&mut b)?;
        let row = Self::decode(b)?;
        if index_id(&row.provider, row.index) != *pos {
            return Err(BAD);
        }
        Ok(Some((id, row)))
    }
    fn at(s: &dyn StateView, provider: &B32, index: u16, by_position: bool) -> Result<(B32, Self), Fail> {
        let pos = index_id(provider, index);
        if by_position {
            let (id, row) = Self::position(s, &pos)?.ok_or(fail(0x304d))?;
            if row.provider != *provider || row.index != index || read(s, INDEX, &id)?.as_deref() != Some(&pos[..]) {
                return Err(BAD.into());
            }
            return Ok((id, row));
        }
        let id = read(s, INDEX, &pos)?.ok_or(fail(0x304d))?.try_into().map_err(|_| BAD)?;
        Ok((id, Self::get(s, &id, false)?.ok_or(fail(0x304d))?))
    }
    fn decode(mut b: &[u8]) -> Result<Self, ExecError> {
        let provider = take(&mut b)?;
        let owner = take(&mut b)?;
        let model = take(&mut b)?;
        let index = u16::from_be_bytes(take(&mut b)?);
        let [status] = take(&mut b)?;
        let changed = u64::from_be_bytes(take(&mut b)?);
        if !(1..=4).contains(&status) || !chain_tx::ids::is_cid(b) {
            return Err(BAD);
        }
        Ok(Self { provider, owner, model, index, status, changed, cid: b.to_vec() })
    }
    fn put(&self, s: &mut dyn StateWrite, id: &B32, by_position: bool) -> Result<(), ExecError> {
        let key = if by_position { index_id(&self.provider, self.index) } else { *id };
        let content = if by_position { &id[..] } else { &[] };
        write(
            s,
            COMMIT,
            &key,
            &[
                content,
                &self.provider[..],
                &self.owner,
                &self.model,
                &self.index.to_be_bytes(),
                &[self.status],
                &self.changed.to_be_bytes(),
                &self.cid,
            ]
            .concat(),
        )
    }
}
struct Audit {
    proof: bool,
    commit: B32,
    challenger: B32,
    round: u8,
    start: u64,
    due: u64,
    pending: u8,
    appealed: bool,
    previous: Vec<B32>,
}
impl Audit {
    fn id(&self) -> B32 {
        if self.proof {
            derived_id(&self.commit, 1, AUDIT)
        } else {
            audit_id(&self.commit)
        }
    }
    fn get(s: &dyn StateView, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = read(s, AUDIT, id)? else { return Ok(None) };
        let mut b = &v[..];
        let commit = take(&mut b)?;
        let challenger = take(&mut b)?;
        let [round, pending, appealed, proof] = take(&mut b)?;
        let start = u64::from_be_bytes(take(&mut b)?);
        let due = u64::from_be_bytes(take(&mut b)?);
        let previous = ids(b, 21)?;
        if round > 4 || (round == 0 && proof == 0) || proof > 1 || pending > 6 || appealed > 1 || due <= start {
            return Err(BAD);
        }
        Ok(Some(Self {
            proof: proof == 1,
            commit,
            challenger,
            round,
            start,
            due,
            pending,
            appealed: appealed == 1,
            previous,
        }))
    }
    fn save(&self, s: &mut dyn StateWrite, now: u64, asset: &B32) -> Result<(), ExecError> {
        let id = self.id();
        write(
            s,
            AUDIT,
            &id,
            &[
                &self.commit[..],
                &self.challenger,
                &[self.round, self.pending, self.appealed as u8, self.proof as u8],
                &self.start.to_be_bytes(),
                &self.due.to_be_bytes(),
                &self.previous.concat(),
            ]
            .concat(),
        )?;
        schedule(s, &id, now, self.due, if self.round == 0 { 5 } else { self.round }, asset)
    }
    fn next(&mut self, s: &mut dyn StateWrite, now: u64, round: u8, asset: &B32) -> Result<(), ExecError> {
        self.start = now;
        self.round = round;
        self.due = now.checked_add(if self.proof && round < 4 { DAY / 2 } else { 2 * DAY }).ok_or(BAD)?;
        self.save(s, now, asset)
    }
}
fn misses(s: &dyn StateView, p: &B32) -> Result<(u64, Vec<u64>), ExecError> {
    let Some(v) = read(s, MISSES, p)? else { return Ok((0, vec![])) };
    let mut b = &v[..];
    let until = u64::from_be_bytes(take(&mut b)?);
    if b.len() > 40 {
        return Err(BAD);
    }
    let mut times = vec![];
    while !b.is_empty() {
        times.push(u64::from_be_bytes(take(&mut b)?))
    }
    Ok((until, times))
}
fn miss(s: &mut dyn StateWrite, p: &B32, now: u64) -> Result<(), ExecError> {
    let (mut until, mut times) = misses(s, p)?;
    times.retain(|t| now.saturating_sub(*t) < 30 * DAY);
    times.push(now);
    if times.len() >= 5 {
        until = now.checked_add(90 * DAY).ok_or(BAD)?;
        times.clear()
    }
    let mut data = until.to_be_bytes().to_vec();
    for t in times {
        data.extend(t.to_be_bytes())
    }
    write(s, MISSES, p, &data)
}
fn eligible(s: &dyn StateView, model: &B32, now: u64) -> Result<Vec<B32>, ExecError> {
    let mut out = vec![];
    for p in list(s, model)? {
        if rep(s, &p)?
            && misses(s, &p)?.0 <= now
            && typed::get::<Principal, _>(s, &keys::principal(&p))?.counts_as_active()
            && Auditor::get(s, &p)?.is_some_and(|a| a.exit == 0 && a.models.contains(model))
        {
            out.push(p)
        }
    }
    Ok(out)
}
fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, commit: B32, c: &Commitment, initial: bool) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let id = audit_id(&commit);
    if Audit::get(s, &id)?.is_some() {
        return Err(fail(0x3044));
    }
    if eligible(s, &c.model, now)?.len() < 28 {
        return Err(fail(0x3050));
    }
    let mut b = bond(s, &c.provider, &cx.params.currency_asset)?;
    b.open_audits = b.open_audits.checked_add(1).ok_or(BAD)?;
    if initial {
        b.commitments.push(commit)
    }
    put_bond(s, &c.provider, &cx.params.currency_asset, &b)?;
    hold(
        s,
        &cx.header.principal,
        &cx.params.currency_asset,
        &id,
        if initial { DEPOSIT + FEE } else { CHALLENGE_STAKE },
    )?;
    Audit {
        proof: false,
        commit,
        challenger: if initial { ZERO32 } else { cx.header.principal },
        round: 0,
        start: now,
        due: 0,
        pending: 0,
        appealed: false,
        previous: vec![],
    }
    .next(s, now, if initial { 1 } else { 4 }, &cx.params.currency_asset)?;
    Ok(())
}
fn listed(rules: &chain_tx::Rules, id: &B32, m: &ModelEntry) -> bool {
    if m.status != chain_tx::ai_models::status::REGISTERED || m.audit_ref.is_empty() {
        return false;
    }
    #[cfg(feature = "test-clock")]
    {
        // One earlier clock seeded an audited entry before the panel
        // could be listed. Match that clock in full, including its limits.
        static BASE: std::sync::OnceLock<chain_tx::Rules> = std::sync::OnceLock::new();
        if earlier_panel(rules) || BASE.get_or_init(|| actions::rules(&actions::clock_genesis())) == rules {
            return true;
        }
    }
    let body = m.body();
    enabled(rules)
        && actions::model_panel::accepts(&body, rules)
        && chain_tx::ai_models::model_id(&body).as_ref() == Some(id)
}
fn register(s: &mut dyn StateWrite, cx: &Cx<'_>, model: B32, index: u16, id: B32, cid: Vec<u8>) -> Result<(), Fail> {
    let m = typed::get::<ModelEntry, _>(s, &keys::model_entry(&model))?;
    if !listed(cx.params, &model, &m) {
        return Err(fail(0x3004));
    }
    let provider = cx.header.key_id;
    let k = index_id(&provider, index);
    let current = registered(cx.params);
    let (by_index, by_id) = if current { (COMMIT, INDEX) } else { (INDEX, COMMIT) };
    if read(s, by_index, &k)?.is_some() || read(s, by_id, &id)?.is_some() {
        return Err(fail(0x304f));
    }
    let b = bond(s, &provider, &cx.params.currency_asset)?;
    if typed::get::<typed::Provider, _>(s, &keys::provider(&provider))?.status != 1
        || b.status > 1
        || b.bond == 0
        || b.bond < b.bond_required
    {
        return Err(fail(0x3009));
    }
    let mut pending = 0;
    for x in &b.commitments {
        if Commitment::get(s, x, current)?.ok_or(BAD)?.status == PENDING {
            pending += 1
        }
    }
    if pending >= 2 || b.commitments.len() >= 64 {
        return Err(fail(0x3051));
    }
    let c = Commitment {
        provider,
        owner: cx.header.principal,
        model,
        index,
        status: PENDING,
        changed: cx.block.time_ms,
        cid,
    };
    open(s, cx, id, &c, true)?;
    c.put(s, &id, current)?;
    let (from, to) = if current { (&id, &k) } else { (&k, &id) };
    write(s, INDEX, from, to)?;
    Ok(())
}
/// Retire a list from the earlier audit table.
pub fn retire_all(s: &mut dyn StateWrite, provider: &B32, ids: &[B32], now: u64, asset: &B32) -> Result<(), Fail> {
    retire_list(&mut Book::earlier(s, *asset), provider, ids, now, false)
}
pub(crate) fn retire_at_exit(
    s: &mut dyn StateWrite,
    provider: &B32,
    ids: &[B32],
    now: u64,
    r: &chain_tx::Rules,
) -> Result<(), Fail> {
    retire_list(&mut Book::at(s, r), provider, ids, now, registered(r))
}
fn retire_list(s: &mut dyn StateWrite, provider: &B32, ids: &[B32], now: u64, current: bool) -> Result<(), Fail> {
    if ids.len() > 64 {
        return Err(fail(0x304d));
    }
    let mut rows = vec![];
    for id in ids {
        let mut c = Commitment::get(s, id, current)?
            .filter(|c| c.provider == *provider && c.status == ATTESTED)
            .ok_or(fail(0x304d))?;
        c.status = RETIRED;
        c.changed = now;
        rows.push((id, c))
    }
    for (id, c) in rows {
        c.put(s, id, current)?
    }
    Ok(())
}
fn retire(s: &mut dyn StateWrite, cx: &Cx<'_>, index: u16) -> Result<(), Fail> {
    let p = cx.header.key_id;
    let mut b = bond(s, &p, &cx.params.currency_asset)?;
    let current = registered(cx.params);
    let id = if current {
        let (id, mut c) = Commitment::at(s, &p, index, true)?;
        if !b.commitments.contains(&id) || c.status != ATTESTED {
            return Err(fail(0x304d));
        }
        c.status = RETIRED;
        c.changed = cx.block.time_ms;
        c.put(s, &id, true)?;
        id
    } else {
        let id: B32 = read(s, INDEX, &index_id(&p, index))?.ok_or(fail(0x304d))?.try_into().map_err(|_| BAD)?;
        if !b.commitments.contains(&id) {
            return Err(fail(0x304d));
        }
        retire_list(s, &p, &[id], cx.block.time_ms, false)?;
        id
    };
    b.commitments.retain(|x| *x != id);
    b.last_retired = cx.block.time_ms;
    put_bond(s, &p, &cx.params.currency_asset, &b)?;
    Ok(())
}
fn challenge(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32) -> Result<(), Fail> {
    let c = Commitment::get(s, &id, registered(cx.params))?.ok_or(fail(0x304d))?;
    if c.status != ATTESTED && !(c.status == RETIRED && cx.block.time_ms.saturating_sub(c.changed) < 30 * DAY) {
        return Err(fail(0x304d));
    }
    open(s, cx, id, &c, false)
}

// A test reference of 100 units gives the acceptance probability.
// The second pass fills vacancies in the original draw order.
fn accept(tdh: u64, draw: u64) -> bool {
    u128::from(draw) * 100 < (u128::from(tdh.min(100)) << 64)
}
// The future mix must be present and the epoch over. No substitute seed.
fn panel(
    s: &dyn StateView,
    a: &Audit,
    params: &crate::params::Params,
    tdh: &dyn crate::tdh::TdhInputs,
    now: u64,
) -> Result<Vec<B32>, ExecError> {
    let epoch = params.epochs.epoch_at(a.start).checked_add(2).ok_or(BAD)?;
    if params.epochs.epoch_at(now) <= epoch {
        return Ok(vec![]);
    }
    let Some(mix) = chain_state::randao::mix_of(s, epoch)? else { return Ok(vec![]) };
    let (owner, model) = if a.proof {
        let r = Proof::get(s, &a.id())?;
        (r.owner, r.model)
    } else {
        let c = Commitment::get(s, &a.commit, registered(params))?.ok_or(BAD)?;
        (c.owner, c.model)
    };
    let pool = eligible(s, &model, now)?;
    if pool.is_empty() {
        return Ok(vec![]);
    }
    let n = if a.round == 4 { 21 } else { 7 };
    let mut weights = Vec::with_capacity(pool.len());
    for p in &pool {
        let w = typed::get::<Principal, _>(s, &keys::principal(p))?.anchor;
        weights.push(crate::tdh::leaf_now(s, tdh, &w)?.map_or(0, |leaf| leaf.identity_tdh));
    }
    let mut out = Vec::with_capacity(n);
    let mut fallback = vec![];
    let id = a.id();
    for i in 0..n * 64 {
        let h = Abi::tagged("6529.AI.Panel.v1").bytes32(&mix).bytes32(&id).uint(a.round.into()).uint(i as u128).hash();
        let pos = h.into_iter().fold(0usize, |r, b| (256 * r + usize::from(b)) % pool.len());
        let p = pool[pos];
        if p != owner && p != a.challenger && !a.previous.contains(&p) && !out.contains(&p) {
            let draw = chain_tx::hash::keccak256_parts(&[&h, b"accept"]);
            let draw = u64::from_be_bytes(draw[..8].try_into().map_err(|_| BAD)?);
            if accept(weights[pos], draw) {
                out.push(p)
            } else if !fallback.contains(&p) {
                fallback.push(p)
            }
        }
        if out.len() == n {
            break;
        }
    }
    for p in fallback {
        if out.len() == n {
            break;
        }
        if !out.contains(&p) {
            out.push(p)
        }
    }
    Ok(out)
}
/// A member signs the EIP-712 digest of AiVerdict. The checksHash on
/// the first chain is Keccak-256 of four consecutive 32-byte words.
/// The words are Keccak-256 of the ASCII string "6529.AI.PanelChecks.v1",
/// the network ID, the proof hash (commitment ID for a commitment vote)
/// and the round start in milliseconds, big endian and zero extended.
/// The verifier derives it from the open audit. The member cannot pick it.
pub fn verdict_digest(network: &B32, id: &B32, round: u8, vote: u8, proof: &B32, start: u64) -> B32 {
    let tag = "6529.AI.PanelChecks.v1";
    // The earlier test clocks signed a different domain.
    #[cfg(feature = "test-clock")]
    let tag = if network == &chain_tx::ids::NETWORK_ID_CHAIN_1 { tag } else { "6529.AI.TestChecks.v1" };
    let checks = Abi::tagged(tag).bytes32(network).bytes32(proof).uint(start.into()).hash();
    let hash = Abi::tagged("AiVerdict(bytes32 auditId,uint8 round,uint8 verdict,bytes32 proofHash,bytes32 checksHash)")
        .bytes32(id)
        .uint(round.into())
        .uint(vote.into())
        .bytes32(proof)
        .bytes32(&checks)
        .hash();
    wire::digest(network, &hash)
}
fn verdict(s: &mut dyn StateWrite, cx: &Cx<'_>, item: wire::Ballot) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut a = Audit::get(s, &item.id)?
        .filter(|a| a.round == item.round && (a.pending == 0 || a.appealed) && now < a.due)
        .ok_or(fail(0x3045))?;
    let members = panel(s, &a, cx.params, cx.tdh, now)?;
    let (n, q) = if a.round == 4 { (21, 15) } else { (7, 5) };
    if members.len() != n {
        return Err(fail(0x3046));
    }
    let proof = if a.proof { Proof::get(s, &item.id)?.hash } else { a.commit };
    let mut nodata = false;
    let mut missing = false;
    let mut yes = vec![];
    let mut no = vec![];
    let mut i = 0;
    for (j, p) in members.iter().enumerate() {
        if item.bits & (1 << j) == 0 {
            miss(s, p, now)?;
            continue;
        }
        let vote = item.votes[i];
        let verify = Auditor::get(s, p)?.ok_or(BAD)?.verify;
        let digest = verdict_digest(&cx.params.rules.network_id, &item.id, a.round, vote, &proof, a.start);
        sig::verify_ed25519(&verify, &digest, &item.signatures[i]).map_err(|_| fail(0x3046))?;
        match vote {
            4 if !a.proof => yes.push(*p),
            5 if !a.proof => no.push(*p),
            1 | 3 if a.proof => {
                yes.push(*p);
                nodata |= vote == 3
            }
            2 | 6 if a.proof => {
                no.push(*p);
                missing |= vote == 6
            }
            _ => return Err(fail(0x3046)),
        }
        i += 1;
    }
    let (vote, winners) = if yes.len() >= q {
        (
            if !a.proof {
                4
            } else if nodata {
                3
            } else {
                1
            },
            yes,
        )
    } else if no.len() >= q {
        (
            if !a.proof {
                5
            } else if missing {
                6
            } else {
                2
            },
            no,
        )
    } else {
        return Err(fail(0x3046));
    };
    if a.round == 4 {
        finish(s, &a, vote, &winners, now, cx.params)?
    } else {
        if a.proof {
            write(s, WINNERS, &item.id, &winners.concat())?
        }
        a.pending = vote;
        a.previous.extend(members);
        a.due = now.checked_add(3 * DAY).ok_or(BAD)?;
        a.save(s, now, &cx.params.currency_asset)?;
    }
    Ok(())
}
fn appeal(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut a = Audit::get(s, &id)?.filter(|a| a.round < 4 && a.pending != 0 && now < a.due).ok_or(fail(0x304a))?;
    hold(s, &cx.header.principal, &cx.params.currency_asset, &appeal_id(&id), APPEAL_STAKE)?;
    a.appealed = true;
    a.next(s, now, 4, &cx.params.currency_asset)?;
    Ok(())
}
fn pool(s: &mut dyn StateWrite, asset: &B32, value: u128) -> Result<(), ExecError> {
    let v = read(s, POOL, asset)?.unwrap_or_else(|| vec![0; 16]);
    let amount = u128::from_be_bytes(v.try_into().map_err(|_| BAD)?).checked_add(value).ok_or(BAD)?;
    write(s, POOL, asset, &amount.to_be_bytes())
}
fn release(s: &mut dyn StateWrite, id: &B32, asset: &B32, amount: u128) -> Result<(), ExecError> {
    let v = read(s, LOCK, id)?.ok_or(BAD)?;
    if v.get(32..64) != Some(asset) || v.get(64..) != Some(&amount.to_be_bytes()) {
        return Err(BAD);
    }
    clear(s, LOCK, id)
}
fn finish(
    s: &mut dyn StateWrite,
    a: &Audit,
    vote: u8,
    winners: &[B32],
    now: u64,
    rules: &chain_tx::Rules,
) -> Result<(), ExecError> {
    let asset = &rules.currency_asset;
    if a.proof {
        return settle_proof(s, a, vote, winners, now, asset);
    }
    let mut c = Commitment::get(s, &a.commit, registered(rules))?.ok_or(BAD)?;
    let mut b = bond(s, &c.provider, asset)?;
    b.open_audits = b.open_audits.checked_sub(1).ok_or(BAD)?;
    let id = audit_id(&a.commit);
    if a.appealed {
        let k = appeal_id(&id);
        if !winners.is_empty() && vote == a.pending {
            release(s, &k, asset, APPEAL_STAKE)?;
            let n = winners.len() as u128;
            for (i, p) in winners.iter().enumerate() {
                money::credit(
                    s,
                    HolderKind::Principal,
                    p,
                    asset,
                    APPEAL_STAKE / n + u128::from((i as u128) < APPEAL_STAKE % n),
                )?;
            }
        } else {
            refund(s, &k)?
        }
    }
    if a.challenger == ZERO32 {
        if c.status != PENDING {
            return Err(BAD);
        }
        release(s, &id, asset, FEE + DEPOSIT)?;
        pool(s, asset, FEE)?;
        if vote == 5 {
            pool(s, asset, DEPOSIT)?
        } else {
            money::credit(s, HolderKind::Principal, &c.owner, asset, DEPOSIT)?
        }
        c.status = if vote == 4 { ATTESTED } else { REJECTED };
        c.changed = now;
    } else {
        if vote == 4 {
            release(s, &id, asset, CHALLENGE_STAKE)?;
            money::credit(s, HolderKind::Principal, &c.owner, asset, CHALLENGE_STAKE)?
        } else {
            refund(s, &id)?
        }
        if vote == 5 {
            if !matches!(c.status, ATTESTED | RETIRED) {
                return Err(BAD);
            }
            count(s, &c.provider, [0, 0, 0, 1])?;
            c.status = REJECTED;
            c.changed = now;
            slash_provider(s, &mut b, &c.provider, &a.challenger, asset, now, 2)?;
        }
    }
    if c.status == REJECTED {
        b.commitments.retain(|x| x != &a.commit)
    }
    c.put(s, &a.commit, registered(rules))?;
    put_bond(s, &c.provider, asset, &b)?;
    clear(s, AUDIT, &id)
}
fn deadline(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let Some(mut a) = Audit::get(s, &it.object_ref)? else { return Ok(()) };
    if a.due != it.due_time || it.data[0] != (if a.round == 0 { 5 } else { a.round }) {
        return Ok(());
    }
    let now = env.block.time_ms;
    if a.round == 0 {
        return settle_proof(s, &a, 0, &[], now, &env.params.currency_asset);
    }
    if a.pending != 0 || a.round == 4 {
        return finish(s, &a, a.pending, &[], now, env.params);
    }
    let members = panel(s, &a, env.params, env.tdh, now)?;
    a.previous.extend(members);
    a.next(s, now, a.round + 1, &env.params.currency_asset)
}

const PROOF: u16 = 0x1c29;
const WINNERS: u16 = 0x1c2a;
const STATS: u16 = 0x1c2b;
const FAULT: u16 = 0x120a;
const STAKE: u128 = 10;
struct Proof {
    provider: B32,
    owner: B32,
    model: B32,
    hash: B32,
    commit: B32,
    sig_hash: B32,
    cid: Vec<u8>,
}
impl Proof {
    fn get(s: &dyn StateView, id: &B32) -> Result<Self, ExecError> {
        let v = read(s, PROOF, id)?.ok_or(BAD)?;
        let mut b = &v[..];
        let provider = take(&mut b)?;
        let owner = take(&mut b)?;
        let model = take(&mut b)?;
        let hash = take(&mut b)?;
        let commit = take(&mut b)?;
        let sig_hash = take(&mut b)?;
        if !b.is_empty() && !chain_tx::ids::is_cid(b) {
            return Err(BAD);
        }
        Ok(Self { provider, owner, model, hash, commit, sig_hash, cid: b.to_vec() })
    }
    fn put(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
        write(
            s,
            PROOF,
            id,
            &[&self.provider[..], &self.owner, &self.model, &self.hash, &self.commit, &self.sig_hash, &self.cid]
                .concat(),
        )
    }
}
fn signed_object(
    s: &dyn StateView,
    cx: &Cx<'_>,
    kind: u8,
    bytes: &[u8],
    signature: &[u8; 64],
    err: u16,
) -> Result<wire::Evidence, Fail> {
    let e = wire::decode_evidence(&cx.params.rules.network_id, kind, bytes).ok_or(fail(err))?;
    let key = typed::get::<typed::ServingKey, _>(s, &keys::serving_key(&e.provider, e.key))?;
    let start = u64::from(e.hour) * (DAY / 24);
    if start > cx.block.time_ms
        || start < key.active_from
        || (key.retired_at != 0 && key.retired_at <= start)
        || !sig::is_enrollable_ed25519_key(&key.public_key)
        || sig::verify_ed25519(&key.public_key, &e.digest, signature).is_err()
    {
        return Err(fail(err));
    }
    Ok(e)
}
fn proof(s: &mut dyn StateWrite, cx: &Cx<'_>, bytes: &[u8], signature: &[u8; 64]) -> Result<(), Fail> {
    let e = signed_object(s, cx, 1, bytes, signature, 0x3043)?;
    let now = cx.block.time_ms;
    let end = (u64::from(e.hour) + 1) * (DAY / 24);
    if now < end || now >= end + 7 * DAY {
        return Err(fail(0x3048));
    }
    let m = typed::get::<ModelEntry, _>(s, &keys::model_entry(&e.model))?;
    if !e.proved
        || !listed(cx.params, &e.model, &m)
        || !m
            .audit_ref
            .iter()
            .any(|a| a.decode_modes & 1 != 0 && u64::from(a.max_context) >= e.tokens && a.proof_kinds.contains(&1))
    {
        return Err(fail(0x3049));
    }
    if eligible(s, &e.model, now)?.len() < 28 {
        return Err(fail(0x3050));
    }
    let id = derived_id(&e.digest, 1, AUDIT);
    if read(s, PROOF, &id)?.is_some() || Audit::get(s, &id)?.is_some() {
        return Err(fail(0x3044));
    }
    let addr = e.provider[12..].try_into().map_err(|_| BAD)?;
    let owner = money::bound_to(s, &addr)?.ok_or(fail(0x3043))?;
    let mut b = bond(s, &e.provider, &cx.params.currency_asset)?;
    if b.bond == 0 || b.status == 5 {
        return Err(fail(0x3009));
    }
    hold(s, &cx.header.principal, &cx.params.currency_asset, &id, STAKE)?;
    b.open_audits = b.open_audits.checked_add(1).ok_or(BAD)?;
    put_bond(s, &e.provider, &cx.params.currency_asset, &b)?;
    Proof {
        provider: e.provider,
        owner,
        model: e.model,
        hash: ZERO32,
        commit: ZERO32,
        sig_hash: chain_tx::hash::keccak256(signature),
        cid: vec![],
    }
    .put(s, &id)?;
    Audit {
        proof: true,
        commit: e.digest,
        challenger: cx.header.principal,
        round: 0,
        start: now,
        due: now.checked_add(DAY).ok_or(BAD)?,
        pending: 0,
        appealed: false,
        previous: vec![],
    }
    .save(s, now, &cx.params.currency_asset)?;
    Ok(())
}
fn respond(s: &mut dyn StateWrite, cx: &Cx<'_>, r: wire::Response) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let mut a = Audit::get(s, &r.id)?.filter(|a| a.proof && a.round == 0 && now < a.due).ok_or(fail(0x3041))?;
    let mut p = Proof::get(s, &r.id)?;
    if p.provider != cx.header.key_id || p.owner != cx.header.principal {
        return Err(fail(codes::NOT_AUTHORIZED_FOR_OBJECT));
    }
    // Only the integer panel accepts responses.
    if r.kind != 1 {
        return Err(fail(0x3005));
    }
    let (cid, c) = Commitment::at(s, &p.provider, r.index, registered(cx.params))?;
    if c.status != ATTESTED || c.model != p.model || c.provider != p.provider {
        return Err(fail(0x304d));
    }
    p.commit = cid;
    p.hash = r.hash;
    p.cid = r.cid;
    p.put(s, &r.id)?;
    a.next(s, now, 1, &cx.params.currency_asset)?;
    Ok(())
}
// Counters for challenges, misses, failed proofs and equivocation.
fn count(s: &mut dyn StateWrite, provider: &B32, delta: [u64; 4]) -> Result<(), ExecError> {
    let v = read(s, STATS, provider)?.unwrap_or_else(|| vec![0; 32]);
    let mut b = &v[..];
    let mut out = vec![];
    for d in delta {
        out.extend(u64::from_be_bytes(take(&mut b)?).checked_add(d).ok_or(BAD)?.to_be_bytes())
    }
    if !b.is_empty() {
        return Err(BAD);
    }
    write(s, STATS, provider, &out)
}
fn slash_provider(
    s: &mut dyn StateWrite,
    b: &mut Bond,
    provider: &B32,
    reporter: &B32,
    asset: &B32,
    now: u64,
    divisor: u128,
) -> Result<(), ExecError> {
    if b.bond != money::balance(s, HolderKind::Bond, provider, asset)? {
        return Err(BAD);
    }
    let slash = b.bond / divisor;
    if slash != 0 {
        money::debit(s, HolderKind::Bond, provider, asset, slash)?;
        b.bond -= slash;
        money::credit(s, HolderKind::Principal, reporter, asset, slash / 2)?;
        pool(s, asset, slash - slash / 2)?;
    }
    if b.status < 4 {
        b.status = 3
    }
    b.suspended_until = b.suspended_until.max(now.checked_add(30 * DAY).ok_or(BAD)?);
    Ok(())
}
fn settle_proof(
    s: &mut dyn StateWrite,
    a: &Audit,
    vote: u8,
    winners: &[B32],
    now: u64,
    asset: &B32,
) -> Result<(), ExecError> {
    let id = a.id();
    let p = Proof::get(s, &id)?;
    let mut b = bond(s, &p.provider, asset)?;
    b.open_audits = b.open_audits.checked_sub(1).ok_or(BAD)?;
    let failed = a.round == 0 || matches!(vote, 2 | 6);
    count(s, &p.provider, [1, u64::from(a.round == 0), u64::from(failed), 0])?;
    if failed {
        slash_provider(s, &mut b, &p.provider, &a.challenger, asset, now, 4)?
    }
    put_bond(s, &p.provider, asset, &b)?;
    if matches!(vote, 1 | 3) {
        release(s, &id, asset, STAKE)?;
        money::credit(s, HolderKind::Principal, &p.owner, asset, STAKE)?
    } else {
        refund(s, &id)?
    }
    if a.appealed {
        let k = appeal_id(&id);
        if winners.is_empty() {
            refund(s, &k)?
        } else if vote == a.pending {
            release(s, &k, asset, APPEAL_STAKE)?;
            for (i, w) in winners.iter().enumerate() {
                let n = winners.len() as u128;
                money::credit(
                    s,
                    HolderKind::Principal,
                    w,
                    asset,
                    APPEAL_STAKE / n + u128::from((i as u128) < APPEAL_STAKE % n),
                )?;
            }
        } else {
            let lock = read(s, LOCK, &k)?.ok_or(BAD)?;
            let mut bytes = &lock[..];
            let appellant = take(&mut bytes)?;
            refund(s, &k)?;
            if matches!((a.pending, vote), (1, 2) | (2, 1)) {
                let mut total = 0u128;
                for p in ids(&read(s, WINNERS, &id)?.ok_or(BAD)?, 7)? {
                    let Some(mut lock) = read(s, LOCK, &p)? else {
                        // A late queue can run after the panel member has already exited.
                        write(s, MISSES, &p, &now.checked_add(90 * DAY).ok_or(BAD)?.to_be_bytes())?;
                        continue;
                    };
                    let mut data = lock.get(64..).ok_or(BAD)?;
                    let amount = u128::from_be_bytes(take(&mut data)?);
                    let slash = amount / 5;
                    lock[64..80].copy_from_slice(&(amount - slash).to_be_bytes());
                    write(s, LOCK, &p, &lock)?;
                    write(s, MISSES, &p, &now.checked_add(90 * DAY).ok_or(BAD)?.to_be_bytes())?;
                    total = total.checked_add(slash).ok_or(BAD)?;
                }
                let reward = total.min(2 * APPEAL_STAKE);
                money::credit(s, HolderKind::Principal, &appellant, asset, reward)?;
                pool(s, asset, total - reward)?;
            }
        }
    }
    clear(s, WINNERS, &id)?;
    clear(s, AUDIT, &id)
}

// Verify both signatures against the serving key at the signed hour.
// Commit the penalty, reward, counter and expiry as one state change.
fn submit_fault(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    kind: u8,
    x: (&[u8], &[u8; 64]),
    y: (&[u8], &[u8; 64]),
) -> Result<B32, Fail> {
    let mut o = Overlay::new(&*s);
    let a = signed_object(&o, cx, kind, x.0, x.1, 0x304b)?;
    let b = signed_object(&o, cx, kind, y.0, y.1, 0x304b)?;
    if a.provider != b.provider || a.key != b.key || a.hour != b.hour || a.index != b.index || a.digest == b.digest {
        return Err(fail(0x304b));
    }
    let id = Abi::tagged("6529.AI.FaultId.v1")
        .uint(kind.into())
        .bytes32(&a.digest.min(b.digest))
        .bytes32(&a.digest.max(b.digest))
        .hash();
    if read(&o, FAULT, &id)?.is_some() {
        return Err(fail(0x304c));
    }
    let signer = match cx.signer {
        Signer::Wallet { address } if address_word(address) == cx.header.key_id && cx.header.principal != ZERO32 => {
            cx.header.principal
        }
        _ => return Err(fail(codes::NOT_AUTHORIZED_FOR_OBJECT)),
    };
    let asset = &cx.params.currency_asset;
    let mut held = bond(&o, &a.provider, asset)?;
    slash_provider(&mut o, &mut held, &a.provider, &signer, asset, cx.block.time_ms, 2)?;
    put_bond(&mut o, &a.provider, asset, &held)?;
    count(&mut o, &a.provider, [0, 0, 0, 1])?;
    let expiry = cx.block.time_ms.checked_add(400 * DAY).ok_or(BAD)?;
    write(&mut o, FAULT, &id, &[&a.provider[..], &expiry.to_be_bytes()].concat())?;
    schedule(&mut o, &id, cx.block.time_ms, expiry, 6, &cx.params.currency_asset)?;
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(AccessError::from)?
    }
    Ok(id)
}

// A partial view for the anchor-dependent test cases. A test fixture
// owns these entries. There is no user operation that can post one.
#[cfg(test)]
const ANCHOR: u16 = 0xe14d;
#[cfg(test)]
fn anchor_key(namespace: u16, window: u32, poster: &B32, index: u16) -> Vec<u8> {
    [&ANCHOR.to_be_bytes()[..], &namespace.to_be_bytes(), &window.to_be_bytes(), poster, &index.to_be_bytes()].concat()
}
#[cfg(test)]
pub fn anchor(
    s: &dyn StateView,
    namespace: u16,
    window: u32,
    poster: &B32,
    index: u16,
) -> Result<Option<(B32, u32, u64)>, ExecError> {
    let k = anchor_key(namespace, window, poster, index);
    let Some(v) = s.get(&k).map_err(AccessError::from)? else { return Ok(None) };
    let mut b = &v[..];
    if take::<2>(&mut b)? != ANCHOR.to_be_bytes() || take::<2>(&mut b)? != [0, 1] {
        return Err(BAD);
    }
    let root = take(&mut b)?;
    let n = u32::from_be_bytes(take(&mut b)?);
    let t = u64::from_be_bytes(take(&mut b)?);
    if !b.is_empty() || root == ZERO32 || n == 0 {
        return Err(BAD);
    }
    Ok(Some((root, n, t)))
}
#[cfg(test)]
pub fn anchor_fixture(
    s: &mut dyn StateWrite,
    namespace: u16,
    window: u32,
    poster: &B32,
    index: u16,
    data: (B32, u32, u64),
) -> Result<(), ExecError> {
    let (root, n, t) = data;
    if !matches!(namespace, 1 | 3)
        || namespace == 3 && index != u16::MAX
        || root == ZERO32
        || n == 0
        || anchor(s, namespace, window, poster, index)?.is_some()
    {
        return Err(BAD);
    }
    let k = anchor_key(namespace, window, poster, index);
    s.set(&k, [&ANCHOR.to_be_bytes()[..], &[0, 1], &root, &n.to_be_bytes(), &t.to_be_bytes()].concat())
        .map_err(AccessError::from)?;
    Ok(())
}
#[cfg(test)]
#[test]
fn anchor_window_namespace_poster_and_key_are_distinct() {
    let base = chain_state::State::new();
    let mut s = Overlay::new(&base);
    let data = ([24; 32], 3, 260_000);
    let p = [37; 32];
    anchor_fixture(&mut s, 3, 4, &p, u16::MAX, data).unwrap();
    assert_eq!(anchor(&s, 3, 4, &p, u16::MAX).unwrap(), Some(data));
    assert!(anchor_fixture(&mut s, 3, 4, &p, u16::MAX, data).is_err());
    for (ns, w, who, i) in [(1, 4, p, u16::MAX), (3, 5, p, u16::MAX), (3, 4, [38; 32], u16::MAX), (3, 4, p, 1)] {
        assert_eq!(anchor(&s, ns, w, &who, i).unwrap(), None);
    }
    assert!(wire::fields(0x1020).is_none());
}
