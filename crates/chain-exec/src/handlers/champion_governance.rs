//! Champion governance in the private preview. Only a passed NETWORK
//! proposal can freeze a champion. A later vote can lift or renew the
//! freeze. The clock ends it without needing a queue write.
use super::{network, Cx};
use crate::error::{ExecError, Fail};
use crate::typed::{self, MakerOrders, Principal, Proposal, Proposal2};
use chain_state::{
    keys::{self, KeyBuilder},
    queue::{self, Item},
    records::AccessError,
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes,
    hash::{Abi, B32, ZERO32},
};

const APPLY: u16 = 0x110e;
const LIFT: u16 = 0x110f;
const LAPSE: u16 = 0x0f23;
const FREEZE: u16 = 0xe160;
const QUEUE: u8 = 3;
const DAY: u64 = 86_400_000;
const TERM: u64 = 90 * DAY;

pub mod notices;

fn invariant() -> Fail {
    ExecError::Invariant("invalid champion governance record").into()
}
fn require(ok: bool, code: u16) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(Fail::field(code, 0))
    }
}
fn read<V: StateView + ?Sized>(s: &V, key: &[u8]) -> Result<Option<Vec<u8>>, Fail> {
    let Some(value) = s.get(key).map_err(AccessError::State)? else { return Ok(None) };
    if value.len() < 4 || value[..2] != key[..2] || value[2..4] != [0, 1] {
        return Err(invariant());
    }
    Ok(Some(value[4..].to_vec()))
}
fn write(s: &mut dyn StateWrite, key: &[u8], payload: &[u8]) -> Result<(), Fail> {
    let value = [&key[..2], &1u16.to_be_bytes(), payload].concat();
    s.set(key, value).map_err(AccessError::State)?;
    Ok(())
}

#[derive(Default, Debug, PartialEq)]
struct Freeze {
    since: u64,
    until: u64,
    prev_since: u64,
    prev_until: u64,
    apply_created: u64,
    lift_created: u64,
    proposal: B32,
}
impl Freeze {
    fn active(&self, t: u64) -> bool {
        self.since <= t && t < self.until
    }
    fn key(id: &B32) -> Vec<u8> {
        KeyBuilder::new(FREEZE).b32(id).build()
    }
    fn load<V: StateView + ?Sized>(s: &V, id: &B32) -> Result<Self, Fail> {
        let Some(raw) = read(s, &Self::key(id))? else { return Ok(Self::default()) };
        Self::decode(&raw)
    }
    fn decode(raw: &[u8]) -> Result<Self, Fail> {
        // Held actions have their own authenticated index. Never erase
        // unknown fields from a later writer of the fixed pause record.
        if raw.len() != 288 || raw[80..].iter().any(|&v| v != 0) {
            return Err(invariant());
        }
        let word = |i: usize| u64::from_be_bytes(raw[i..i + 8].try_into().unwrap());
        let v = Self {
            since: word(0),
            until: word(8),
            prev_since: word(16),
            prev_until: word(24),
            apply_created: word(32),
            lift_created: word(40),
            proposal: raw[48..80].try_into().unwrap(),
        };
        if v.since > v.until || v.prev_since > v.prev_until || v.prev_until > v.since {
            return Err(invariant());
        }
        Ok(v)
    }
    fn store(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), Fail> {
        let mut raw = [0u8; 288];
        for (field, value) in raw.chunks_exact_mut(8).zip([
            self.since,
            self.until,
            self.prev_since,
            self.prev_until,
            self.apply_created,
            self.lift_created,
        ]) {
            field.copy_from_slice(&value.to_be_bytes());
        }
        raw[48..80].copy_from_slice(&self.proposal);
        write(s, &Self::key(id), &raw)
    }
}

// Keep the fixed Freeze record readable. Its two most recent periods are
// enough for current admission, but old Store anchors can still be valid.
// The preview's Freeze key has exactly a family and an id. A u64 suffix
// distinguishes the cursor (0) from periods (index + 1).
mod archive {
    use super::*;
    use crate::meter::Meter;

    const WINDOW: u64 = 7 * DAY;

    fn key(id: &B32, suffix: u64) -> Vec<u8> {
        KeyBuilder::new(FREEZE).b32(id).u64(suffix).build()
    }

    fn pair(raw: &[u8]) -> Result<(u64, u64), Fail> {
        if raw.len() != 16 {
            return Err(invariant());
        }
        let lo = u64::from_be_bytes(raw[..8].try_into().unwrap());
        let hi = u64::from_be_bytes(raw[8..].try_into().unwrap());
        if lo >= hi {
            return Err(invariant());
        }
        Ok((lo, hi))
    }

    fn cursor(s: &dyn StateWrite, m: &Meter, id: &B32) -> Result<(u64, u64), Fail> {
        m.add(chain_tx::work::TrialQuotes::W1.prices().read())?;
        let Some(raw) = read(s, &key(id, 0))? else { return Ok((0, 0)) };
        let (lo, hi) = pair(&raw)?;
        if hi - lo > WINDOW {
            return Err(invariant());
        }
        Ok((lo, hi))
    }

    fn period(s: &dyn StateWrite, m: &Meter, id: &B32, i: u64) -> Result<(u64, u64), Fail> {
        let suffix = i.checked_add(1).ok_or_else(invariant)?;
        m.add(chain_tx::work::TrialQuotes::W1.prices().read())?;
        let raw = read(s, &key(id, suffix))?.ok_or_else(invariant)?;
        pair(&raw)
    }

    // The state can gain one nonempty interval per transition. If the
    // oldest is stale, reclaim one slot in that same transition. If it is
    // live, all stored intervals are live and disjoint, so each contains
    // a distinct millisecond in the window. The number of rows can never
    // exceed the peak number of live intervals, even after a long gap.
    pub(super) fn displace(s: &mut dyn StateWrite, m: &Meter, id: &B32, old: (u64, u64), now: u64) -> Result<(), Fail> {
        let (a, b) = old;
        if a > b || b > now {
            return Err(invariant());
        }
        if a == b || now - b >= WINDOW {
            return Ok(());
        }
        let (mut lo, hi) = cursor(s, m, id)?;
        let next = hi.checked_add(1).ok_or_else(invariant)?;
        let mut drop_key = None;
        if lo < hi {
            let last = period(s, m, id, hi - 1)?;
            if last.1 > a {
                return Err(invariant());
            }
            let first = if hi - lo == 1 { last } else { period(s, m, id, lo)? };
            if first.1 > last.1 {
                return Err(invariant());
            }
            if now - first.1 >= WINDOW {
                lo += 1;
                drop_key = Some(key(id, lo));
            }
        }
        m.add(chain_tx::work::TrialQuotes::W1.prices().read())?;
        if next - lo > WINDOW || read(s, &key(id, next))?.is_some() {
            return Err(invariant());
        }
        let writes = if drop_key.is_some() { 3 } else { 2 };
        m.add(writes * chain_tx::work::TrialQuotes::W1.prices().commit())?;
        if let Some(k) = drop_key {
            s.delete(&k).map_err(AccessError::State)?;
        }
        write(s, &key(id, next), &[a.to_be_bytes(), b.to_be_bytes()].concat())?;
        write(s, &key(id, 0), &[lo.to_be_bytes(), next.to_be_bytes()].concat())
    }

    // Seek inside sorted non-overlapping half-open intervals. At most
    // thirty period probes for 604,800,000 distinct millisecond anchors.
    pub(super) fn contains(s: &dyn StateWrite, m: &Meter, id: &B32, anchor: u64, upper: u64) -> Result<bool, Fail> {
        let (mut lo, mut hi) = cursor(s, m, id)?;
        let (mut lower, mut ceiling) = (0, upper);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (a, b) = period(s, m, id, mid)?;
            if a < lower || b > ceiling {
                return Err(invariant());
            }
            if anchor < a {
                hi = mid;
                ceiling = a;
            } else if anchor >= b {
                lo = mid + 1;
                lower = b;
            } else {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub(crate) fn freeze_on_branch(raw: Option<&[u8]>, end: u64) -> Result<bool, Fail> {
    let Some(bytes) = raw else { return Ok(false) };
    let data = bytes.strip_prefix(&[0xe1, 0x60, 0, 1]).ok_or_else(invariant)?;
    let f = Freeze::decode(data)?;
    if end < f.prev_since {
        return Err(invariant());
    }
    Ok(f.active(end) || (f.prev_since <= end && end < f.prev_until))
}

pub fn frozen(s: &dyn StateWrite, id: &B32, now: u64) -> Result<bool, Fail> {
    frozen_read(s, id, now)
}

/// Check admission before the fee or nonce can change.
pub fn frozen_read<V: StateView + ?Sized>(s: &V, id: &B32, now: u64) -> Result<bool, Fail> {
    Ok(Freeze::load(s, id)?.active(now))
}

/// The champion's own entry contributes nothing. Leave the denominator intact.
pub fn recused(p: &Proposal2, owner: &B32) -> bool {
    matches!(p.op_type, APPLY | LIFT) && p.op_version == 1 && p.action == owner.as_slice()
}

fn action_hash(op: u16, id: &B32) -> B32 {
    Abi::tagged(if op == APPLY { "FreezeApplyBody(bytes32 championId)" } else { "FreezeLiftBody(bytes32 championId)" })
        .bytes32(id)
        .hash()
}

/// NETWORK calls this inside its execution overlay after its verdict.
/// Charge the actual action work here, before any writes.
pub(crate) fn execute_freeze(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, p: &Proposal2) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let rules = &cx.params.rules;
    require(
        matches!(rules.joint_version(), 19 | 20)
            && cx.params.network()
            && matches!(p.op_type, APPLY | LIFT)
            && p.op_version == 1,
        codes::UNKNOWN_VERSION,
    )?;
    require(p.account == network::account(), 0x1004)?;
    require(
        p.status == Proposal::OPEN
            && p.created_ms <= now
            && now < p.expires_ms
            && p.expires_ms - p.created_ms <= rules.max_proposal_ms,
        codes::PROPOSAL_CLOSED,
    )?;
    let champion: B32 = p.action.as_slice().try_into().map_err(|_| invariant())?;
    if action_hash(p.op_type, &champion) != p.action_hash || *id == ZERO32 || rules.max_proposal_ms >= TERM {
        return Err(invariant());
    }
    let principal = typed::get::<Principal, _>(s, &keys::principal(&champion))?;
    require(principal.kind == 5 || principal.is_champion(), 0x3101)?;
    let mut f = Freeze::load(s, &champion)?;
    let active = f.active(now);
    if f.since > now {
        return Err(invariant());
    }
    let displaced = (f.prev_since, f.prev_until);
    let mut maker = None;
    let mut due = None;
    let work = if p.op_type == APPLY {
        require(p.created_ms > f.lift_created, 0x3125)?;
        let end = p.created_ms.checked_add(TERM).ok_or(Fail::field(codes::LIMIT, 0))?;
        if active {
            f.until = f.until.max(end);
        } else {
            f.prev_since = f.since;
            f.prev_until = f.until;
            f.since = now;
            f.until = end;
            let key = keys::maker_orders(&champion);
            let mut orders = typed::get::<MakerOrders, _>(s, &key)?;
            if orders.open != 0 || orders.counter != 0 {
                orders.counter = orders.counter.checked_add(1).ok_or(Fail::field(codes::LIMIT, 0))?;
                maker = Some((key, orders));
            }
        }
        f.apply_created = f.apply_created.max(p.created_ms);
        f.proposal = *id;
        due = Some(f.until);
        if active {
            65_400
        } else if maker.is_some() {
            74_300
        } else {
            67_900
        }
    } else {
        require(p.created_ms >= f.apply_created, 0x3125)?;
        f.lift_created = f.lift_created.max(p.created_ms);
        if active {
            f.until = now;
            due = Some(now);
            63_400
        } else {
            18_100
        }
    };
    cx.meter.add(work)?;
    if p.op_type == LIFT && active {
        decisions::note_lift(s, cx, &champion, &f)?;
    }
    if p.op_type == APPLY && !active {
        archive::displace(s, cx.meter, &champion, displaced, now)?;
    }
    if let Some((key, orders)) = maker {
        typed::put(s, &key, &orders)?;
    }
    f.store(s, &champion)?;
    if let Some(due_time) = due {
        let notice = Item { kind: LAPSE, due_time, object_ref: champion, data: vec![] };
        if chain_tx::actions::active(rules) {
            return notices::push(s, rules, now, notice).map_err(Fail::Stop);
        }
        queue::add(s, QUEUE, now, notice)?;
    }
    Ok(())
}

/// A renewed freeze leaves stale queue entries. A lapse never clears the
/// interval. The separate timer is authoritative for each held head.
pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &crate::params::Env<'_>) -> Result<(), ExecError> {
    if !matches!(env.params.rules.joint_version(), 19 | 20)
        || !env.params.network()
        || it.kind != LAPSE
        || !it.data.is_empty()
        || it.due_time > env.block.time_ms
    {
        return Err(ExecError::Invariant("invalid champion lapse"));
    }
    match decisions::verify_lapse(s, &it.object_ref, env.block.time_ms, it.due_time) {
        Ok(()) => Ok(()),
        Err(Fail::Stop(e)) => Err(e),
        Err(Fail::Rule(_)) => Err(ExecError::Invariant("failed champion lapse read")),
    }
}
pub fn item_cost(it: &Item) -> u64 {
    if it.kind == LAPSE {
        // Read the interval, head, position, timer and at most one marker.
        // Five present reads plus 5,000 for the check fit this reservation.
        chain_tx::work::champions::FREEZE_LAPSE
    } else {
        u64::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::{code_of, cx, principal, wallet_header, BLOCK},
        params::Params,
        signer::Signer,
    };
    use chain_state::State;
    use chain_tx::rules::Rules;
    const C: B32 = [2; 32];
    fn proposal(op: u16, c: u64) -> Proposal2 {
        Proposal2 {
            account: network::account(),
            op_type: op,
            op_version: 1,
            action: C.to_vec(),
            action_hash: action_hash(op, &C),
            status: Proposal::OPEN,
            created_ms: c,
            expires_ms: c + DAY,
            ..Default::default()
        }
    }
    fn run(s: &mut State, p: &Proposal2) -> Result<(), Fail> {
        let params = Params::new(Rules::rule19_preview([3; 32]));
        let h = wallet_header();
        let signer = Signer::Wallet { address: [8; 20] };
        execute_freeze(s, &cx(&h, &signer, &params), &[7; 32], p)
    }
    fn state() -> State {
        let mut s = State::new();
        let mut p = principal();
        p.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
        typed::put(&mut s, &keys::principal(&C), &p).unwrap();
        s
    }
    #[test]
    fn network_freeze_and_tie_break() {
        let mut s = state();
        let now = BLOCK.time_ms;
        let c = now - 500;
        let a = proposal(APPLY, c);
        assert_eq!(
            chain_tx::hash::hex(&a.action_hash),
            "0xc44320a49b2ddb543926232b8d3c39afe7d430c2b7d35d96a212daa84fb6bce1"
        );
        assert_eq!(
            chain_tx::hash::hex(&proposal(LIFT, c).action_hash),
            "0xaf143a9b006769fed2057f476ef5b0678e79c4ddfa1fe7b39a05d9fa6a2cc6ea"
        );
        assert!(recused(&a, &C));
        assert!(!recused(&a, &[4; 32]));
        typed::put(&mut s, &keys::maker_orders(&C), &MakerOrders { open: 1, counter: 8 }).unwrap();
        run(&mut s, &a).unwrap();
        assert!(frozen(&s, &C, now).unwrap());
        assert!(frozen_read(&s as &dyn StateView, &C, now).unwrap());
        assert!(!frozen(&s, &C, c + TERM).unwrap());
        let raw = s.get(&Freeze::key(&C)).unwrap().unwrap();
        assert_eq!(raw.len(), 292);
        assert_eq!(&raw[..4], &[0xe1, 0x60, 0, 1]);
        assert_eq!(&raw[4..12], &now.to_be_bytes());
        assert_eq!(&raw[12..20], &(c + TERM).to_be_bytes());
        run(&mut s, &proposal(APPLY, c + 1)).unwrap();
        assert!(frozen(&s, &C, c + TERM).unwrap());
        assert_eq!(typed::get::<MakerOrders, _>(&s, &keys::maker_orders(&C)).unwrap().counter, 9);
        assert_eq!(code_of(run(&mut s, &proposal(LIFT, c))), 0x3125);
        run(&mut s, &proposal(LIFT, c + 1)).unwrap();
        assert!(!frozen(&s, &C, now).unwrap());
        assert_eq!(code_of(run(&mut s, &proposal(APPLY, c + 1))), 0x3125);
        assert_eq!(queue::head(&s, QUEUE).unwrap().pending, 3);
        // Lapse entries survive the rehearsal clock's currency switch.
        let mut params = Params::new(Rules::rule19_preview([3; 32]));
        params.rules.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        let env = crate::params::Env {
            params: &params,
            block: crate::params::Block { time_ms: now + TERM + DAY, ..BLOCK },
            ..crate::handlers::testkit::env()
        };
        let ran = queue::run(&mut s, QUEUE, env.block.time_ms, 10, 200_000, item_cost, |s, it| run_item(s, &it, &env))
            .unwrap();
        assert_eq!(ran.len(), 3);
        assert_eq!(queue::head(&s, QUEUE).unwrap().pending, 0);
    }
    #[test]
    fn lift_before_apply_and_invalid_inputs() {
        let mut s = state();
        let c = BLOCK.time_ms - 10;
        run(&mut s, &proposal(LIFT, c)).unwrap();
        assert_eq!(queue::head(&s, QUEUE).unwrap().pending, 0);
        assert_eq!(code_of(run(&mut s, &proposal(APPLY, c))), 0x3125);
        let mut bad = proposal(APPLY, c + 1);
        bad.account = [8; 32];
        assert_eq!(code_of(run(&mut s, &bad)), 0x1004);
        assert_eq!(code_of(run(&mut State::new(), &proposal(APPLY, c + 1))), 0x3101);
        let mut bad = proposal(APPLY, c + 1);
        bad.action_hash = ZERO32;
        assert!(matches!(run(&mut s, &bad), Err(Fail::Stop(_))));
        run(&mut s, &proposal(APPLY, c + 1)).unwrap();
        assert!(frozen(&s, &C, BLOCK.time_ms).unwrap());
    }

    mod period_archive {
        use super::*;
        use crate::meter::{Meter, Metered};

        fn at(s: &mut State, op: u16, time: u64, maximum: u64) -> Result<(u64, u64), Fail> {
            let params = Params::new(Rules::rule19_preview([3; 32]));
            let h = wallet_header();
            let signer = Signer::Wallet { address: [8; 20] };
            let block = crate::params::Block { time_ms: time, ..BLOCK };
            let mut call = cx(&h, &signer, &params);
            let meter = Meter::new(maximum, 0, 0);
            call.meter = &meter;
            call.block = &block;
            let snap = s.fork();
            execute_freeze(&mut Metered::new(s, &snap, &meter), &call, &[7; 32], &proposal(op, time))?;
            assert!(meter.op_work() <= chain_tx::network::PAUSE_ACTION_BOUND.0);
            assert!(meter.handler_bytes() <= chain_tx::network::PAUSE_ACTION_BOUND.1);
            Ok((meter.op_work(), meter.handler_bytes()))
        }

        fn event(s: &mut State, op: u16, time: u64) {
            at(s, op, time, u64::MAX).unwrap();
        }

        fn value(s: &State, suffix: u64) -> Option<Vec<u8>> {
            read(s, &KeyBuilder::new(FREEZE).b32(&C).u64(suffix).build()).unwrap()
        }

        #[test]
        fn five_pauses_remember_every_inside_and_every_gap_through_the_last_millisecond() {
            let start = BLOCK.time_ms;
            let mut s = state();
            for day in 0..5 {
                let t = start + day * DAY;
                event(&mut s, APPLY, t);
                event(&mut s, LIFT, t + 2);
            }
            let now = start + 7 * DAY;
            let roots = s.roots();
            for day in 0..5 {
                let t = start + day * DAY;
                for step in [0, 1, 2, DAY - 1] {
                    let m = Meter::unlimited();
                    assert_eq!(frozen_at_anchor_metered(&s, &C, t + step, now, &m).unwrap(), step < 2);
                    assert!(m.op_work() <= 4 * 3_700);
                    assert!(!frozen_at_anchor(&s, &[7; 32], t + step, now).unwrap());
                }
            }
            assert_eq!(code_of(frozen_at_anchor(&s, &C, start - 1, now).map(|_| ())), codes::LIMIT);
            assert_eq!(code_of(frozen_at_anchor(&s, &C, now + 1, now).map(|_| ())), codes::LIMIT);
            assert_eq!(s.roots(), roots);
        }

        #[test]
        fn repeated_pause_and_lift_at_one_instant_cannot_erase_a_prior_period() {
            let t = BLOCK.time_ms;
            let mut s = state();
            event(&mut s, APPLY, t);
            event(&mut s, LIFT, t + 2);
            for n in 3..8 {
                event(&mut s, APPLY, t + n);
                event(&mut s, LIFT, t + n);
            }
            assert!(frozen_at_anchor(&s, &C, t, t + 9).unwrap());
            assert!(frozen_at_anchor(&s, &C, t + 1, t + 9).unwrap());
            for offset in 2..10 {
                assert!(!frozen_at_anchor(&s, &C, t + offset, t + 9).unwrap());
            }
            assert!(value(&s, 1).is_some());
            assert!(value(&s, 2).is_none());
        }

        #[test]
        fn first_expired_period_is_collected_without_forgetting_its_live_successor() {
            let t = BLOCK.time_ms;
            let mut s = state();
            for n in 0..4 {
                event(&mut s, APPLY, t + n * 5);
                event(&mut s, LIFT, t + n * 5 + 2);
            }
            let now = t + 7 * DAY + 2;
            assert!(value(&s, 1).is_some());
            assert!(value(&s, 2).is_some());
            let k = keys::maker_orders(&C);
            typed::put(&mut s, &k, &MakerOrders { open: 1, counter: 9 }).unwrap();
            let roots = s.roots();
            assert_eq!(code_of(at(&mut s, APPLY, now, 109_799).map(|_| ())), codes::WORK_EXHAUSTED);
            assert_eq!(s.roots(), roots);
            let (work, _) = at(&mut s, APPLY, now, 109_800).unwrap();
            assert_eq!(work, 109_800);
            assert_eq!(typed::get::<MakerOrders, _>(&s, &k).unwrap().counter, 10);
            assert!(value(&s, 1).is_none());
            assert!(value(&s, 2).is_some());
            assert!(value(&s, 3).is_some());
            assert!(!frozen_at_anchor(&s, &C, t + 2, now).unwrap());
            for n in 1..4 {
                assert!(frozen_at_anchor(&s, &C, t + n * 5, now).unwrap());
                assert!(!frozen_at_anchor(&s, &C, t + n * 5 + 2, now).unwrap());
            }
            assert!(frozen_at_anchor(&s, &C, now, now).unwrap());
        }

        #[test]
        fn corrupt_or_missing_period_cannot_be_treated_as_permission() {
            let t = BLOCK.time_ms;
            let mut s = state();
            for n in 0..3 {
                event(&mut s, APPLY, t + 5 * n);
                event(&mut s, LIFT, t + 5 * n + 2);
            }
            let now = t + 20;
            let mut broken = s.fork();
            let k = KeyBuilder::new(FREEZE).b32(&C).u64(1).build();
            broken.delete(&k).unwrap();
            let roots = broken.roots();
            assert!(matches!(frozen_at_anchor(&broken, &C, t, now), Err(Fail::Stop(_))));
            assert!(matches!(at(&mut broken, APPLY, now, u64::MAX), Err(Fail::Stop(_))));
            assert_eq!(broken.roots(), roots);
            for payload in [vec![0; 15], vec![0; 16], vec![2; 17], [3u64.to_be_bytes(), 2u64.to_be_bytes()].concat()] {
                let mut broken = s.fork();
                write(&mut broken, &k, &payload).unwrap();
                let roots = broken.roots();
                assert!(matches!(frozen_at_anchor(&broken, &C, t, now), Err(Fail::Stop(_))));
                assert_eq!(broken.roots(), roots);
            }
        }

        #[test]
        fn lift_while_unfrozen_remembers_interval_and_queues_nothing() {
            let mut s = state();
            let t0 = BLOCK.time_ms - 10;
            let t1 = BLOCK.time_ms;

            assert!(!frozen(&s, &C, t1).unwrap());
            assert_eq!(Freeze::load(&s, &C).unwrap(), Freeze::default());

            run(&mut s, &proposal(LIFT, t0)).unwrap();

            let f = Freeze::load(&s, &C).unwrap();
            assert_eq!(f.lift_created, t0);
            assert_eq!(f.since, 0);
            assert_eq!(f.until, 0);
            assert_eq!(f.prev_since, 0);
            assert_eq!(f.prev_until, 0);
            assert_eq!(f.apply_created, 0);
            assert_eq!(f.proposal, ZERO32);
            assert!(!frozen(&s, &C, t1).unwrap());
            assert_eq!(queue::head(&s, QUEUE).unwrap().pending, 0);

            for offset in 1..=3u64 {
                let t = t1 + offset;
                assert!(!frozen(&s, &C, t).unwrap());
                assert_eq!(Freeze::load(&s, &C).unwrap(), f);
                assert_eq!(queue::head(&s, QUEUE).unwrap().pending, 0);
            }

            assert!(!frozen_at_anchor(&s, &C, t1, t1 + 7 * DAY).unwrap());
        }

        #[test]
        fn immediate_renewal_then_lift_and_three_pauses_keep_every_gap_and_cutoff() {
            let t = BLOCK.time_ms;
            let mut s = state();
            event(&mut s, APPLY, t);
            event(&mut s, APPLY, t + 1);
            assert!(frozen(&s, &C, t + TERM).unwrap());
            assert!(!frozen(&s, &C, t + TERM + 1).unwrap());
            event(&mut s, LIFT, t + 2);
            for n in 0..3 {
                event(&mut s, APPLY, t + 10 + n * 5);
                event(&mut s, LIFT, t + 10 + n * 5 + 2);
            }
            let now = t + 7 * DAY;
            let roots = s.roots();
            for step in 0..=23 {
                let anchor = t + step;
                let expected = matches!(step, 0 | 1 | 10 | 11 | 15 | 16 | 20 | 21);
                let m = Meter::unlimited();
                assert_eq!(frozen_at_anchor_metered(&s, &C, anchor, now, &m).unwrap(), expected);
                assert!(m.op_work() <= 4 * 3_700);
            }
            assert_eq!(code_of(frozen_at_anchor(&s, &C, t - 1, now).map(|_| ())), codes::LIMIT);
            assert_eq!(code_of(frozen_at_anchor(&s, &C, now + 1, now).map(|_| ())), codes::LIMIT);
            assert_eq!(s.roots(), roots);
        }

        #[test]
        fn later_lift_on_lifted_champion_and_stale_reapply_tie_break() {
            let start = BLOCK.time_ms;
            let mut s = state();
            event(&mut s, APPLY, start);
            event(&mut s, LIFT, start + 2);
            assert!(!frozen(&s, &C, start + 3).unwrap());
            let pending = queue::head(&s, QUEUE).unwrap().pending;
            event(&mut s, LIFT, start + 3);
            let latest = Freeze::load(&s, &C).unwrap();
            assert_eq!((latest.since, latest.until), (start, start + 2));
            assert_eq!(latest.lift_created, start + 3);
            assert_eq!(queue::head(&s, QUEUE).unwrap().pending, pending);
            let before = s.roots();
            assert!(!frozen(&s, &C, start + 4).unwrap());
            assert_eq!(code_of(at(&mut s, APPLY, start + 3, u64::MAX).map(|_| ())), 0x3125);
            assert_eq!(s.roots(), before);
            event(&mut s, APPLY, start + 4);
            assert!(frozen(&s, &C, start + 4).unwrap());
            assert!(frozen_at_anchor(&s, &C, start, start + 5).unwrap());
            assert!(frozen_at_anchor(&s, &C, start + 1, start + 5).unwrap());
            assert!(!frozen_at_anchor(&s, &C, start + 2, start + 5).unwrap());
            assert!(!frozen_at_anchor(&s, &C, start + 3, start + 5).unwrap());
            assert!(frozen_at_anchor(&s, &C, start + 4, start + 5).unwrap());
            assert!(frozen(&s, &C, start + 5).unwrap());
        }

        #[test]
        fn archive_query_exact_work_succeeds_and_one_short_fails_before_mutation() {
            let t = BLOCK.time_ms;
            let mut s = state();
            for n in 0..4 {
                event(&mut s, APPLY, t + n * 5);
                event(&mut s, LIFT, t + n * 5 + 2);
            }
            let now = t + 7 * DAY + 2;
            let anchor = t + 2;
            let roots = s.roots();
            let m = Meter::unlimited();
            assert!(!frozen_at_anchor_metered(&s, &C, anchor, now, &m).unwrap());
            let exact = m.op_work();
            assert_eq!(exact, 4 * 3_700);
            assert_eq!(s.roots(), roots);
            let short = Meter::new(exact - 1, 0, 0);
            assert_eq!(
                code_of(frozen_at_anchor_metered(&s, &C, anchor, now, &short).map(|_| ())),
                codes::WORK_EXHAUSTED
            );
            assert!(short.out_of_work());
            assert_eq!(s.roots(), roots);
            let enough = Meter::new(exact, 0, 0);
            assert!(!frozen_at_anchor_metered(&s, &C, anchor, now, &enough).unwrap());
            assert!(!enough.out_of_work());
            assert_eq!(enough.op_work(), exact);
            assert_eq!(s.roots(), roots);
        }

        #[test]
        fn sampled_intervals_match_a_linear_calendar_with_logarithmic_reads() {
            let t = BLOCK.time_ms;
            let mut s = state();
            let mut periods = Vec::new();
            for n in 0..65 {
                let a = t + n * 30_000;
                let b = a + 1 + (n * 47) % 29_999;
                event(&mut s, APPLY, a);
                event(&mut s, LIFT, b);
                periods.push((a, b));
            }
            let now = t + 65 * 30_000;
            let roots = s.roots();
            for &(a, b) in &periods {
                for anchor in [a - 1, a, b - 1, b] {
                    let expected = periods.iter().any(|&(start, end)| start <= anchor && anchor < end);
                    let m = Meter::unlimited();
                    assert_eq!(frozen_at_anchor_metered(&s, &C, anchor, now, &m).unwrap(), expected);
                    assert!(m.op_work() <= 8 * 3_700);
                }
            }
            assert_eq!(s.roots(), roots);
        }
    }
}

mod voting;
pub use voting::{approved, open_vote, run, winner, Ballot};

pub(crate) mod authority;
#[cfg(feature = "test-clock")]
#[doc(hidden)]
pub mod clock_drafts;
mod storage_key;
pub(crate) use storage_key::{storage_binding_key, storage_key};
pub(crate) mod authority_history;
pub(crate) mod budget;
pub(crate) use decisions::vote_at;
pub use decisions::{count_service, voted_funding_quote, RotationQuote};
pub(crate) mod decisions;
pub(crate) mod draw_history;
#[cfg(test)]
pub(crate) mod p61;
pub(crate) mod p61_flex;
pub(crate) mod roster;
#[cfg(test)]
pub(crate) mod term_trace;
pub(crate) mod timeline;

#[cfg(test)]
mod key_preview;

mod committee;
pub use committee::verify_committee;

#[cfg(test)]
mod adjudication;
mod findings;
pub(crate) use findings::barred_for;
pub use findings::independent;
pub use findings::{audit_first, audit_limits, barred, paused, rehearse_finding, track_wake};

/// The caller supplies its execution meter. A closed interval can still
/// change which recommendations are eligible until the seven-day cutoff.
pub fn frozen_at_anchor_metered(
    s: &dyn StateWrite,
    id: &B32,
    anchor: u64,
    now: u64,
    meter: &crate::meter::Meter,
) -> Result<bool, Fail> {
    require(anchor <= now && now - anchor <= 7 * DAY, codes::LIMIT)?;
    meter.add(chain_tx::work::TrialQuotes::W1.prices().read())?;
    let f = Freeze::load(s, id)?;
    if f.active(anchor) || (f.prev_since <= anchor && anchor < f.prev_until) {
        return Ok(true);
    }
    if anchor >= f.prev_since {
        return Ok(false);
    }
    archive::contains(s, meter, id, anchor, f.prev_since)
}

/// Unmetered preview reader for existing off-chain consumers.
pub fn frozen_at_anchor(s: &dyn StateWrite, id: &B32, anchor: u64, now: u64) -> Result<bool, Fail> {
    frozen_at_anchor_metered(s, id, anchor, now, &crate::meter::Meter::unlimited())
}
