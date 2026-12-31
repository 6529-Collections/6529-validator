//! NETWORK actions run only after the proposal handler verifies its account and weight.
pub(crate) mod nft;
use super::{network, Cx};
use crate::error::{ExecError, Fail};
use crate::typed::{self, Asset, BridgeContract, BridgeLine};
use crate::{bridge, eth::lines, outbox};
use chain_state::keys;
use chain_state::records::AccessError;
use chain_state::state::{Overlay, StateView, StateWrite};
use chain_tx::bridge::{self as b, kind, status, BridgeLineKey};
use chain_tx::codes::Reject;
use chain_tx::eth_lines::{state, EthLineRole};
use chain_tx::hash::{word_address, Abi, B32, ZERO32};
use chain_tx::outbox::{self as ob, EntryFields};
use chain_tx::r19_bridge::{self as tx, Action, Setting};
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
#[doc(hidden)]
pub use nft::export_prefix;

const NOTICE: u64 = 604_800;
const LEGACY_END: u16 = 0xe180;
const REGISTER_END: u16 = 0x1c06;
const HELD_REGISTERS: u16 = 0x1c07;
const LANE: u16 = 0xe181;
fn err(code: u16) -> Fail {
    Fail::Rule(Reject::new(code))
}
fn guard(ok: bool, code: u16) -> Result<(), Fail> {
    if ok {
        Ok(())
    } else {
        Err(err(code))
    }
}
fn address(w: &B32) -> Result<[u8; 20], Fail> {
    word_address(w).ok_or_else(|| err(0x3306))
}
fn key(f: u16, id: &[u8]) -> Vec<u8> {
    [&f.to_be_bytes()[..], id].concat()
}
fn load<V: StateView + ?Sized>(s: &V, f: u16, id: &[u8]) -> Result<Option<Vec<u8>>, ExecError> {
    let Some(v) = s.get(&key(f, id)).map_err(AccessError::State)? else { return Ok(None) };
    if v.get(..4) != Some(&[&f.to_be_bytes()[..], &[0, 1]].concat()[..]) {
        return Err(ExecError::Invariant("bridge record version"));
    }
    Ok(Some(v[4..].to_vec()))
}
fn write(s: &mut dyn StateWrite, f: u16, id: &[u8], payload: &[u8]) -> Result<(), ExecError> {
    s.set(&key(f, id), [&f.to_be_bytes()[..], &[0, 1], payload].concat()).map_err(AccessError::State)?;
    Ok(())
}
fn remove(s: &mut dyn StateWrite, f: u16, id: &[u8]) -> Result<(), ExecError> {
    s.delete(&key(f, id)).map_err(AccessError::State)?;
    Ok(())
}
/// Select by the installed rules. Never fall back to a row from another profile.
pub(crate) struct RegisterBook {
    end: u16,
    index: u16,
    suffix: &'static [u8],
}
impl RegisterBook {
    // The earlier profile uses register zero for the mask.
    const EARLIER: Self = Self { end: LEGACY_END, index: LEGACY_END, suffix: &[0, 0] };
    pub(crate) fn new(r: &Rules) -> Self {
        if tx::registered_ends(r) {
            Self { end: REGISTER_END, index: HELD_REGISTERS, suffix: &[] }
        } else {
            Self::EARLIER
        }
    }
    pub(crate) fn held(&self, s: &dyn StateView) -> Result<u32, ExecError> {
        let Some(v) = load(s, self.index, self.suffix)? else { return Ok(0) };
        let mask = u32::from_be_bytes(v.try_into().map_err(|_| ExecError::Invariant("register mask"))?);
        if self.index == HELD_REGISTERS && mask == 0 {
            return Err(ExecError::Invariant("empty register mask"));
        }
        Ok(mask)
    }
    fn due(&self, s: &dyn StateView, reg: u16) -> Result<Option<u64>, ExecError> {
        if self.end == REGISTER_END && !(1..=32).contains(&reg) {
            return Err(ExecError::Invariant("register index"));
        }
        let Some(v) = load(s, self.end, &reg.to_be_bytes())? else { return Ok(None) };
        let due = u64::from_be_bytes(v.try_into().map_err(|_| ExecError::Invariant("register end length"))?);
        if self.end == REGISTER_END && due == 0 {
            return Err(ExecError::Invariant("zero register deadline"));
        }
        Ok(Some(due))
    }
    pub(crate) fn indexed(&self, s: &dyn StateView, reg: u16, mask: u32) -> Result<Option<u64>, ExecError> {
        let due = self.due(s, reg)?;
        if self.end == REGISTER_END && (mask & (1 << (reg - 1)) != 0) != due.is_some() {
            return Err(ExecError::Invariant("register mask and deadline disagree"));
        }
        Ok(due)
    }
    fn checked(&self, s: &dyn StateView, reg: u16) -> Result<Option<u64>, ExecError> {
        if self.end == REGISTER_END {
            self.indexed(s, reg, self.held(s)?)
        } else {
            self.due(s, reg)
        }
    }
    pub(crate) fn update(
        &self,
        s: &mut dyn StateWrite,
        reg: u16,
        mask: u32,
        due: Option<u64>,
    ) -> Result<(), ExecError> {
        if !(1..=32).contains(&reg) {
            return Err(ExecError::Invariant("register index"));
        }
        let bit = 1 << (reg - 1);
        let next = if let Some(at) = due {
            write(s, self.end, &reg.to_be_bytes(), &at.to_be_bytes())?;
            mask | bit
        } else {
            remove(s, self.end, &reg.to_be_bytes())?;
            mask & !bit
        };
        if next == 0 {
            remove(s, self.index, self.suffix)
        } else {
            write(s, self.index, self.suffix, &next.to_be_bytes())
        }
    }
    pub(crate) fn code_changed(
        &self,
        s: &mut dyn StateWrite,
        reg: u16,
        charge: &mut dyn FnMut() -> Result<(), Fail>,
    ) -> Result<(), Fail> {
        charge()?;
        if self.end == REGISTER_END {
            charge()?;
            let mask = self.held(s)?;
            if self.indexed(s, reg, mask)?.is_some() {
                self.update(s, reg, mask, None)?;
            }
        } else if self.due(s, reg)?.is_some() {
            charge()?;
            let mask = self.held(s)?;
            self.update(s, reg, mask, None)?;
        }
        Ok(())
    }
}
// Used only by the earlier NFT fixture.
fn ending(s: &dyn StateView, reg: u16) -> Result<Option<u64>, ExecError> {
    RegisterBook::EARLIER.due(s, reg)
}
fn live(s: &dyn StateView, r: &Rules, reg: u16) -> Result<(), Fail> {
    guard(lines::register_live(s, reg)? && RegisterBook::new(r).checked(s, reg)?.is_none(), 0x2d08)
}
fn in_use(s: &dyn StateView, reg: u16) -> Result<bool, Fail> {
    let count = bridge::bridge_state(s)?.lines;
    guard(count <= 8, 0x3306)?;
    for i in 1..=count {
        let l = bridge::line(s, &b::line_id(i as u16))?.ok_or_else(|| err(0x3306))?;
        if !matches!(l.status, status::ACTIVE | status::CLOSING) {
            continue;
        }
        if l.move_register == reg {
            return Ok(true);
        }
        if l.kind != kind::ESCROWED || l.status != status::ACTIVE {
            continue;
        }
        if l.register_line == reg {
            return Ok(true);
        }
        for a in &l.contracts {
            let c = bridge::contract(s, &address(a)?)?.ok_or_else(|| err(0x3306))?;
            if c.index >= l.force_index && c.open_register == reg {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn end_register(
    s: &mut dyn StateWrite,
    r: &Rules,
    reg: u16,
    account: [u8; 20],
    clear: bool,
    at: u64,
    now: u64,
) -> Result<(), Fail> {
    guard((1..=32).contains(&reg), 0x1002)?;
    let l = lines::line(s, reg)?.ok_or_else(|| err(0x1002))?;
    guard(l.role == EthLineRole::CONSUMPTION_REGISTER && l.account == account, 0x1002)?;
    guard(l.state == state::LIVE, 0x2d08)?;
    let book = RegisterBook::new(r);
    // Earlier refusals witnessed the deadline alone. Only the registered
    // profile checks both keys before deciding whether to change them.
    let (prior, checked) = if book.end == REGISTER_END {
        let mask = book.held(s)?;
        (book.indexed(s, reg, mask)?, Some(mask))
    } else {
        (book.due(s, reg)?, None)
    };
    let next = if clear {
        guard(prior == Some(at), 0x2d0d)?;
        None
    } else {
        guard(prior.is_none(), 0x2d0a)?;
        guard(!in_use(s, reg)?, 0x2d0b)?;
        Some((now / 1000).checked_add(NOTICE).ok_or_else(|| err(0x2d02))?)
    };
    let mask = match checked {
        Some(mask) => mask,
        None => book.held(s)?,
    };
    book.update(s, reg, mask, next)?;
    Ok(())
}
fn lower(
    s: &mut dyn StateWrite,
    r: &Rules,
    now: u64,
    line: [u8; 20],
    limit: u8,
    value: u128,
    proposal: B32,
) -> Result<(), Fail> {
    let c = bridge::contract(s, &line)?.ok_or_else(|| err(0x1002))?;
    let l = bridge::line(s, &c.line_id)?.ok_or_else(|| err(0x1002))?;
    guard(outbox::count(s)? < ob::LIST_MAX, 0x2d01)?;
    guard(lines::register_live(s, l.register_line)?, 0x2d08)?;
    let fields = EntryFields {
        issuer_kind: ob::ISSUER_SYSTEM,
        issuer: network::account(),
        policy_hash: network::policy_hash(r),
        line: address(&l.line_address)?,
        kind: ob::kind::LIMIT_LOWER,
        data_hash: Abi::tagged("6529.OutboxLimit.v1").uint(limit.into()).uint(value).hash(),
        expires_at: now / 1000 + 172_800,
        origin: proposal,
        ..Default::default()
    };
    outbox::append(s, r, &outbox::Append { fields, register_line: l.register_line, hook_ref: ZERO32 }, now)?;
    Ok(())
}
fn open_register(s: &dyn StateView, r: &Rules, given: u16) -> Result<(), Fail> {
    guard(given != 0 && given == r.outbox_open_register, 0x3306)?;
    live(s, r, given)
}
fn successor(
    s: &mut dyn StateWrite,
    r: &Rules,
    id: B32,
    l: &mut BridgeLine,
    to: B32,
    register: u16,
    open: u16,
) -> Result<(), Fail> {
    guard(l.move_register == 0, 0x3308)?;
    guard(l.contracts.len() < usize::from(r.max_line_contracts.min(3)) && l.next_index > 0, 0x3306)?;
    open_register(s, r, open)?;
    let a = address(&to)?;
    let role = if l.kind == kind::LOCKED { EthLineRole::W6529_GATEWAY } else { EthLineRole::ASSET_ESCROW };
    guard(
        bridge::contract(s, &a)?.is_none()
            && lines::eth_line_of(s, &a)?.is_some_and(|(_, e)| e.role == role && e.state == state::LIVE),
        0x3306,
    )?;
    live(s, r, register)?;
    guard(open != register, 0x3306)?;
    let idx = l.next_index;
    l.next_index = idx.checked_add(1).unwrap_or(0);
    l.contracts.push(to);
    l.seen.push(0);
    if register != l.register_line {
        l.move_register = register;
        l.move_index = idx;
    }
    typed::put(
        s,
        &keys::bridge_contract(&to),
        &BridgeContract {
            line_id: id,
            index: idx,
            closed_register: register,
            open_register: open,
            ..Default::default()
        },
    )?;
    Ok(())
}
fn set_line(s: &mut dyn StateWrite, r: &Rules, now: u64, height: u64, v: Setting) -> Result<(), Fail> {
    guard((1..=r.max_bridge_lines.min(8)).contains(&v.index), 0x3306)?;
    let id = b::line_id(v.index);
    let Some(mut l) = bridge::line(s, &id)? else {
        guard(
            !v.contracts.is_empty()
                && v.contracts.len() <= usize::from(r.max_line_contracts.min(3))
                && v.symbol.len() <= 11,
            0x3306,
        )?;
        open_register(s, r, v.open)?;
        live(s, r, r.outbox_value_register)?;
        guard(v.open != r.outbox_value_register, 0x3306)?;
        let mut spec = r.clone();
        let offset = usize::from(v.index - 1);
        let mut symbol = [0; 11];
        symbol[..v.symbol.len()].copy_from_slice(v.symbol.as_bytes());
        spec.bridge_line_keys[offset] = BridgeLineKey {
            kind: v.kind,
            status: v.status,
            decimals: v.decimals,
            remote_token: address(&v.remote)?,
            symbol_length: v.symbol.len() as u8,
            symbol,
            cap: v.cap,
            min_amount: v.minimum,
        };
        spec.bridge_contracts_keys[offset].c = [address(&v.contracts[0])?, [0; 20], [0; 20]];
        let mut overlay = Overlay::new(&*s);
        guard(bridge::make_line(&mut overlay, &spec, v.index, height)? == Some(0), 0x3306)?;
        let k = keys::bridge_contract(&v.contracts[0]);
        let mut contract = typed::get::<BridgeContract, _>(&overlay, &k)?;
        contract.open_register = v.open;
        typed::put(&mut overlay, &k, &contract)?;
        if v.contracts.len() > 1 {
            let mut l = bridge::line(&overlay, &id)?.ok_or_else(|| err(0x3306))?;
            for to in &v.contracts[1..] {
                successor(&mut overlay, r, id, &mut l, *to, r.outbox_value_register, v.open)?;
            }
            typed::put(&mut overlay, &keys::bridge_line(&id), &l)?;
        }
        for (k, val) in overlay.into_diff() {
            if let Some(data) = val { s.set(&k, data) } else { s.delete(&k) }.map_err(AccessError::State)?;
        }
        return Ok(());
    };
    guard(
        matches!(l.status, status::ACTIVE | status::CLOSING)
            && l.kind == v.kind
            && l.remote_token == v.remote
            && v.contracts.starts_with(&l.contracts),
        0x3306,
    )?;
    let asset = typed::get::<Asset, _>(s, &keys::asset(&l.asset_id))?;
    guard(
        if l.kind == kind::LOCKED {
            v.decimals == 18 && v.symbol.is_empty()
        } else {
            v.decimals == asset.decimals && v.symbol == asset.symbol && v.status == status::ACTIVE
        },
        0x3306,
    )?;
    guard(l.status != status::CLOSING || v.status == status::CLOSING, 0x3306)?;
    let pending = l.next_min_from_ms != 0 && now < l.next_min_from_ms;
    let current = if !pending && l.next_min_from_ms != 0 { l.next_min } else { l.min_amount };
    if v.minimum != current && !(pending && v.minimum == l.next_min) {
        guard(v.minimum <= (l.cap / u128::from(r.bridge_min_divisor.max(1))).max(1), 0x3306)?;
        if v.minimum < current {
            l.min_amount = v.minimum;
            l.next_min = 0;
            l.next_min_from_ms = 0;
        } else {
            l.min_amount = current;
            l.next_min = v.minimum;
            l.next_min_from_ms = now.checked_add(NOTICE * 1000).ok_or_else(|| err(0x3306))?;
        }
    }
    l.status = v.status;
    if v.contracts.len() == l.contracts.len() {
        guard(v.open == 0, 0x3306)?;
    } else {
        guard(v.contracts.len() == l.contracts.len() + 1 && l.move_register == 0, 0x3306)?;
        let reg = l.register_line;
        successor(s, r, id, &mut l, *v.contracts.last().ok_or_else(|| err(0x3306))?, reg, v.open)?;
    }
    typed::put(s, &keys::bridge_line(&id), &l)?;
    Ok(())
}

fn waiting(s: &dyn StateView, id: &B32, to: &B32, register: u16) -> Result<(BridgeLine, BridgeContract), Fail> {
    let l = bridge::line(s, id)?.ok_or_else(|| err(0x1002))?;
    let c = bridge::contract(s, &address(to)?)?.ok_or_else(|| err(0x3309))?;
    guard(
        c.line_id == *id
            && c.withdrawn == 0
            && c.index > l.force_index
            && c.closed_register == register
            && l.contracts.contains(to),
        0x3309,
    )?;
    Ok((l, c))
}
fn move_line(
    s: &mut dyn StateWrite,
    r: &Rules,
    id: B32,
    to: B32,
    reg: u16,
    withdraw: bool,
    open: u16,
) -> Result<(), Fail> {
    let mut l = bridge::line(s, &id)?.ok_or_else(|| err(0x1002))?;
    guard(matches!(l.status, status::ACTIVE | status::CLOSING), 0x3301)?;
    if withdraw {
        let (_, mut c) = waiting(s, &id, &to, reg)?;
        let pos = l.contracts.iter().position(|w| *w == to).ok_or_else(|| err(0x3309))?;
        let mut deadline = 0;
        for prev in &l.contracts[..pos] {
            if let Some(l) = lane(s, &network::account(), &address(prev)?)? {
                deadline = deadline.max(l.previous);
            }
        }
        let (line, _) = lines::eth_line_of(s, &address(&to)?)?.ok_or_else(|| err(0x330a))?;
        guard(lines::eth_delivered_line(s, line)?.is_some_and(|d| d.complete || d.timestamp >= deadline), 0x330a)?;
        guard(pos < l.seen.len(), 0x3306)?;
        l.contracts.remove(pos);
        l.seen.remove(pos);
        c.withdrawn = 1;
        if l.move_register != 0 && l.move_index == c.index {
            l.move_register = 0;
            l.move_index = 0;
        }
        typed::put(s, &keys::bridge_contract(&to), &c)?;
    } else {
        guard(reg != l.register_line, 0x3306)?;
        successor(s, r, id, &mut l, to, reg, open)?;
    }
    typed::put(s, &keys::bridge_line(&id), &l)?;
    Ok(())
}
pub fn check_network_create(s: &dyn StateView, r: &Rules, code: u16, body: &Value) -> Result<(), Fail> {
    if matches!(code, tx::CALL | tx::VOID) {
        return Ok(tx::network_check(code, body)?);
    }
    match tx::network_action(code, body)? {
        Action::Move { line, successor, register, withdraw: true, .. } => {
            waiting(s, &line, &successor, register)?;
        }
        Action::End { register, clear: true, at, .. } => {
            guard((1..=32).contains(&register) && RegisterBook::new(r).checked(s, register)? == Some(at), 0x2d0d)?;
        }
        _ => {}
    }
    Ok(())
}
/// Only the NETWORK proposal executor may call this after approval.
pub(crate) fn run_network(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    code: u16,
    body: &Value,
    proposal_id: &B32,
) -> Result<(), Fail> {
    guard(*proposal_id != ZERO32, 0x1004)?;
    let (work, _) = tx::network_work_in(code, &cx.params.rules).ok_or_else(|| err(0x0107))?;
    cx.meter.add(work)?;
    let now = cx.block.time_ms;
    let r = &cx.params.rules;
    if matches!(code, tx::CALL | tx::VOID) {
        let action = tx::ethereum_body(code, body, r).map_err(|_| err(0x2d09))?;
        let auth = Issuer {
            kind: ob::ISSUER_SYSTEM,
            id: network::account(),
            policy: network::policy_hash(r),
            origin: *proposal_id,
        };
        return match action {
            tx::Ethereum::Approve(call) => {
                guard(u64::from(call.notice) >= NOTICE, 0x2d05)?;
                issue_call(s, cx, auth, call)
            }
            tx::Ethereum::Void(index, id) => void_call(s, cx, auth, index, id),
        };
    }
    match tx::network_action(code, body)? {
        Action::Lower { line, limit, value } => lower(s, r, now, line, limit, value, *proposal_id),
        Action::Set(v) => set_line(s, r, now, cx.block.height, v),
        Action::Move { line, successor, register, withdraw, open } => {
            move_line(s, r, line, successor, register, withdraw, open)
        }
        Action::End { register, account, clear, at } => end_register(s, r, register, account, clear, at, now),
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;
    use crate::typed::{EthLine, EthLineOf, OutboxEntry};
    use chain_state::state::State;
    use chain_tx::hash::address_word;

    fn list(s: &mut State, index: u16, role: u8) {
        let account = [index as u8; 20];
        typed::put(s, &keys::eth_line(index), &EthLine { account, role, state: state::LIVE, ..Default::default() })
            .unwrap();
        typed::put(s, &keys::eth_line_of(&account), &EthLineOf { line: index }).unwrap();
    }
    fn fixture() -> (State, Rules, Setting) {
        let mut s = State::new();
        let mut r = Rules::with_later_ops([9; 32]);
        b::set_entry_values(&mut r);
        r.outbox_value_register = 1;
        r.outbox_open_register = 2;
        r.outbox_end_tries = 0;
        for i in 1..=3 {
            list(&mut s, i, EthLineRole::CONSUMPTION_REGISTER);
        }
        for i in 4..=5 {
            list(&mut s, i, EthLineRole::W6529_GATEWAY);
        }
        let a = Setting {
            index: 1,
            kind: kind::LOCKED,
            remote: address_word(&[7; 20]),
            contracts: vec![address_word(&[4; 20])],
            decimals: 18,
            symbol: String::new(),
            cap: 100_000,
            minimum: 5,
            status: status::ACTIVE,
            open: 2,
        };
        (s, r, a)
    }
    #[test]
    fn bridge_register_and_limit() {
        let (mut s, r, mut a) = fixture();
        let before = s.roots();
        a.minimum = 101;
        assert_eq!(set_line(&mut s, &r, 0, 1, a.clone()), Err(err(0x3306)));
        assert_eq!(s.roots(), before);
        a.minimum = 5;
        set_line(&mut s, &r, 0, 1, a.clone()).unwrap();
        let lid = b::line_id(1);
        a.minimum = 7;
        a.open = 0;
        set_line(&mut s, &r, 1000, 1, a).unwrap();
        let l = bridge::line(&s, &lid).unwrap().unwrap();
        assert_eq!((l.min_amount, l.next_min), (5, 7));
        let mut m = l.clone();
        m.remote_min = 1;
        let mut current = r.clone();
        current.version = 19;
        current.ops.push((0x010c, 2));
        assert_eq!(bridge::minimum_at(&m, &current, m.next_min_from_ms - 1), 5);
        assert_eq!(bridge::minimum_at(&m, &current, m.next_min_from_ms), 7);
        current.version = 18;
        assert_eq!(bridge::minimum_at(&m, &current, m.next_min_from_ms), 5);
        lower(&mut s, &r, 1000, [4; 20], 2, 102, [7; 32]).unwrap();
        let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
        assert_eq!((e.line, e.kind, e.expires_at, e.origin), ([4; 20], 6, 172801, [7; 32]));
        assert_eq!(e.issuer, network::account());
        end_register(&mut s, &r, 3, [3; 20], false, 0, 1000).unwrap();
        assert_eq!(RegisterBook::new(&r).checked(&s, 3).unwrap(), Some(604801));
        assert_eq!(end_register(&mut s, &r, 3, [3; 20], true, 11, 2000), Err(err(0x2d0d)));
        end_register(&mut s, &r, 3, [3; 20], true, 604801, 2000).unwrap();
        assert!(RegisterBook::new(&r).checked(&s, 3).unwrap().is_none());
    }
    #[test]
    fn earlier_refusals_do_not_need_a_register_mask_opening() {
        let (mut s, r, _) = fixture();
        end_register(&mut s, &r, 3, [3; 20], false, 0, 0).unwrap();
        let expected = [keys::eth_line(3), key(LEGACY_END, &[0, 3])].into_iter().collect();
        let (app, registry) = s.roots();
        let bytes = s.witness(&expected).encode_witness();
        for (clear, at, code) in [(false, 0, 0x2d0a), (true, NOTICE + 1, 0x2d0d)] {
            let recorder = chain_state::state::Recorder::new(&s);
            let mut fork = chain_state::Overlay::new(&recorder);
            assert_eq!(end_register(&mut fork, &r, 3, [3; 20], clear, at, 0), Err(err(code)));
            assert!(fork.into_diff().is_empty());
            assert_eq!(recorder.keys(), expected);
            let mut compact = State::decode_witness(&bytes, &app, &registry).unwrap();
            assert_eq!(end_register(&mut compact, &r, 3, [3; 20], clear, at, 0), Err(err(code)));
            assert_eq!(compact.roots(), (app, registry));
        }
    }

    #[test]
    fn decided_register_keeps_the_notice_and_full_tail() {
        let (mut s, mut r, _) = fixture();
        r.version = 19;
        r.ops.push((0x010c, 2));
        typed::put(&mut s, &keys::eth_deliver(), &crate::typed::EthDeliver { done_number: 64, ..Default::default() })
            .unwrap();
        end_register(&mut s, &r, 3, [3; 20], false, 0, 0).unwrap();
        assert!(live(&s, &r, 3).is_err());
        let deadline = NOTICE + 100;
        let fields = EntryFields {
            issuer_kind: ob::ISSUER_SYSTEM,
            issuer: network::account(),
            kind: ob::kind::CALL,
            expires_at: deadline,
            ..Default::default()
        };
        let request = outbox::Append { fields, register_line: 3, hook_ref: ZERO32 };
        outbox::append(&mut s, &r, &request, 1000).unwrap();
        let mut out = lines::Listed::default();
        r.version = 18;
        lines::finish_registers(&mut s, &r, NOTICE * 1000, &mut out).unwrap();
        assert_eq!(out.work, 0);
        assert!(lines::register_live(&s, 3).unwrap());
        r.version = 19;
        lines::finish_registers(&mut s, &r, NOTICE * 1000 - 1, &mut out).unwrap();
        assert!(out.work > 0);
        assert!(lines::register_live(&s, 3).unwrap());
        lines::finish_registers(&mut s, &r, NOTICE * 1000, &mut out).unwrap();
        let reg = lines::line(&s, 3).unwrap().unwrap();
        assert_eq!((reg.state, reg.end_time), (state::ENDED, deadline + 86400));
        assert_eq!(RegisterBook::new(&r).held(&s).unwrap(), 0);
        assert!(RegisterBook::new(&r).checked(&s, 3).unwrap().is_none());
        assert_eq!(lines::deliver(&s).unwrap().unwrap().ending, 4);
        assert!(outbox::append(&mut s, &r, &request, NOTICE * 1000).is_err());
    }
    #[test]
    fn move_waits_for_space_and_blocks_end() {
        let (mut s, mut r, a) = fixture();
        set_line(&mut s, &r, 0, 1, a).unwrap();
        let id = b::line_id(1);
        let to = address_word(&[5; 20]);
        assert_eq!(move_line(&mut s, &r, id, to, 3, false, 2), Err(err(0x3306)));
        r.max_line_contracts = 2;
        move_line(&mut s, &r, id, to, 3, false, 2).unwrap();
        assert_eq!(end_register(&mut s, &r, 3, [3; 20], false, 0, 0), Err(err(0x2d0b)));
        assert_eq!(bridge::line(&s, &id).unwrap().unwrap().move_register, 3);
        assert_eq!(waiting(&s, &id, &to, 3).unwrap().1.index, 1);
        use chain_tx::eth_lines::{EthEvent, EventKind};
        let mut ev = EthEvent {
            line: 5,
            block_number: 101,
            log_index: 7,
            topics: vec![EventKind::LimitSet.topic0(), uint_word(3)],
            data_length: 32,
            data: uint_word(999).to_vec(),
        };
        assert_eq!(bridge::gateway_event(&mut s, &[5; 20], &ev, 99, true).unwrap(), "cap");
        let l = bridge::line(&s, &id).unwrap().unwrap();
        assert_eq!(
            (l.force_index, l.force_address, l.register_line, l.cap, l.move_register, l.move_index),
            (1, to, 3, 999, 0, 0)
        );
        ev.block_number = 100;
        bridge::gateway_event(&mut s, &[4; 20], &ev, 99, true).unwrap();
        assert_eq!(bridge::line(&s, &id).unwrap().unwrap().force_index, 1);
        ev.topics = vec![EventKind::Burned.topic0(), uint_word(1)];
        ev.data_length = 160;
        ev.data = vec![0; 160];
        bridge::gateway_event(&mut s, &[5; 20], &ev, 99, true).unwrap();
        assert_eq!(bridge::line(&s, &id).unwrap().unwrap().seen, vec![0, 1]);
    }
}

use crate::params::{Env, Params};
use crate::signer::Signer;
use crate::{held_money, money};
use chain_state::queue::{self, Item};
use chain_tx::hash::address_word;

pub mod personal;

mod currency;
const HASHLOCK: u16 = 0xe182;

#[derive(Debug, Clone, Eq, PartialEq)]
struct Lock {
    principal: B32,
    sender: [u8; 20],
    recipient: [u8; 20],
    asset: B32,
    amount: u128,
    hash: B32,
    timeout: u64,
}
impl Lock {
    fn encode(&self) -> Vec<u8> {
        [
            &self.sender[..],
            &self.recipient,
            &self.asset,
            &self.amount.to_be_bytes(),
            &self.hash,
            &self.timeout.to_be_bytes(),
            if self.principal == ZERO32 { &[][..] } else { &self.principal[..] },
        ]
        .concat()
    }
    fn decode(x: &[u8]) -> Result<Self, ExecError> {
        let bad = ExecError::Invariant("hash lock length");
        if x.len() != 128 && (x.len() != 160 || x[128..] == ZERO32) {
            return Err(bad);
        }
        Ok(Self {
            sender: x[..20].try_into().map_err(|_| bad.clone())?,
            recipient: x[20..40].try_into().map_err(|_| bad.clone())?,
            asset: x[40..72].try_into().map_err(|_| bad.clone())?,
            amount: u128::from_be_bytes(x[72..88].try_into().map_err(|_| bad.clone())?),
            hash: x[88..120].try_into().map_err(|_| bad.clone())?,
            principal: if x.len() == 128 { ZERO32 } else { x[128..].try_into().map_err(|_| bad.clone())? },
            timeout: u64::from_be_bytes(x[120..128].try_into().map_err(|_| bad)?),
        })
    }
    fn due(&self) -> Result<u64, ExecError> {
        self.timeout.checked_add(tx::GRACE_MS).ok_or(ExecError::Invariant("hash lock deadline overflow"))
    }
}
fn read_lock<V: StateView + ?Sized>(s: &V, id: &B32) -> Result<Option<Lock>, ExecError> {
    let Some(data) = load(s, HASHLOCK, id)? else { return Ok(None) };
    let lock = Lock::decode(&data)?;
    if lock.amount == 0 || held_money::held(s, id, &lock.asset)? != lock.amount {
        return Err(ExecError::Invariant("hash lock balance"));
    }
    Ok(Some(lock))
}
fn pay(s: &mut dyn StateWrite, id: &B32, lock: &Lock, to: &[u8; 20], height: u64) -> Result<(), ExecError> {
    held_money::pay_out(s, id, &lock.asset, to, lock.amount, height)?;
    remove(s, HASHLOCK, id)
}
fn retired(asset: B32, p: &Params) -> bool {
    asset != p.currency_asset && asset == chain_tx::ids::asset_fake6529()
}
fn release_to_identity(s: &mut dyn StateWrite, id: &B32, l: &Lock, p: &B32) -> Result<(), ExecError> {
    money::debit(s, held_money::KIND, id, &l.asset, l.amount)?;
    money::credit(s, keys::HolderKind::Principal, p, &l.asset, l.amount)?;
    remove(s, HASHLOCK, id)
}
fn refund(s: &mut dyn StateWrite, id: &B32, l: &Lock, height: u64) -> Result<(), ExecError> {
    if l.principal == ZERO32 {
        pay(s, id, l, &l.sender, height)
    } else {
        let (to, _) = crate::heirs::heir(s, &l.principal)?;
        release_to_identity(s, id, l, &to)
    }
}
fn wallet_address<V: StateView + ?Sized>(s: &V, signer: &Signer, p: B32, shared: bool) -> Result<[u8; 20], Fail> {
    let (address, kind) = match signer {
        Signer::PreIdentity { address } if p == ZERO32 => return Ok(*address),
        Signer::Wallet { address } if p != ZERO32 => (*address, Principal::PERSON),
        Signer::Member { address } if p != ZERO32 && shared => (*address, Principal::SHARED),
        _ => return Err(err(0x0205)),
    };
    if kind == Principal::PERSON {
        guard(crate::policy::bound_to(s, &address)? == Some(p), 0x2101)?;
    }
    let key = keys::principal(&p);
    guard(chain_state::records::exists(s, &key)?, 0x2101)?;
    let record = typed::get::<Principal, _>(s, &key)?;
    guard(record.kind == kind && record.status == Principal::ACTIVE, 0x0205)?;
    Ok(address)
}
/// The timeout is final when its preceding millisecond belongs to an earlier epoch.
fn finalized<V: StateView + ?Sized>(s: &V, p: &Params, timeout: u64) -> Result<bool, ExecError> {
    use crate::consensus::ffg::Finality;
    let last = timeout.checked_sub(1).ok_or(ExecError::Invariant("zero hash lock deadline"))?;
    if p.epochs.slot_at(last).is_none() {
        return Err(ExecError::Invariant("missing clock at hash lock timeout"));
    }
    let f = typed::get::<Finality, _>(s, &keys::finality())?;
    Ok(f.finalized.epoch > p.epochs.epoch_at(last))
}
fn check_claim<V: StateView + ?Sized>(
    s: &V,
    params: &Params,
    signer: &Signer,
    principal: B32,
    id: B32,
    secret: B32,
    now: u64,
) -> Result<Lock, Fail> {
    if tx::person_locks(params) && principal != ZERO32 {
        return personal::proof(s, params, signer, principal, &id, &secret, now)?.ok_or_else(|| Fail::field(0x2b08, 1));
    }
    if params.rules.joint_19() {
        return currency::claim(s, params, signer, principal, &id, &secret, now);
    }
    #[cfg(any(test, feature = "test-clock"))]
    if personal::selected(params) {
        if let Some(l) = personal::proof(s, params, signer, principal, &id, &secret, now)? {
            return Ok(l);
        }
    }
    let sender = match signer {
        Signer::PreIdentity { address } | Signer::Wallet { address } => address,
        _ => return Err(err(0x0205)),
    };
    let l = read_lock(s, &id)?.filter(|l| l.recipient == *sender).ok_or_else(|| Fail::field(0x2b08, 1))?;
    wallet_address(s, signer, principal, false)?;
    guard(!retired(l.asset, params), 0x2b0c)?;
    if l.asset != params.currency_asset && principal == ZERO32 {
        return Err(Fail::field(0x2b0d, 1));
    }
    guard(l.asset != params.currency_asset || principal == ZERO32, 0x2101)?;
    if now >= l.due()? || finalized(s, params, l.timeout)? {
        return Err(Fail::field(0x2b09, 1));
    }
    if tx::secret_hash(&secret) != l.hash {
        return Err(Fail::field(0x2b0a, 2));
    }

    Ok(l)
}
/// Check every refusal before charging the claimed amount. Invalid secrets cost the lock nothing.
pub(crate) fn claimed_total<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    a: &chain_tx::envelope::Admitted,
    signer: &Signer,
) -> Result<Option<u128>, Fail> {
    let chain_tx::ops::Op::Devnet(body) = &a.op else { return Ok(None) };
    if body.row().code != tx::CLAIM {
        return Ok(None);
    }
    body.check(&a.tx.header, env.params)?;

    let tx::Transfer::Claim { lock, secret } = tx::transfer(tx::CLAIM, body.value(), &a.tx.header, env.params)? else {
        return Err(err(0x0107));
    };
    let l = check_claim(view, env.params, signer, a.tx.header.principal, lock, secret, env.block.time_ms)?;
    Ok((l.asset == env.params.currency_asset).then_some(l.amount))
}
fn lock_transfer(s: &mut dyn StateWrite, cx: &Cx<'_>, op: tx::Transfer) -> Result<(), Fail> {
    if cx.params.rules.joint_19() {
        if tx::person_locks(cx.params) {
            let p = cx.header.principal;
            match &op {
                tx::Transfer::Lock { asset, amount, recipient, hash, timeout } if p != ZERO32 => {
                    guard(*asset != cx.params.currency_asset && !retired(*asset, cx.params), 0x2101)?;
                    let sender = wallet_address(s, cx.signer, p, false)?;
                    cx.meter.add(tx::hashlock_other_asset())?;
                    let key = keys::asset(asset);
                    if !chain_state::records::exists(s, &key)? {
                        return Err(Fail::field(0x1002, 1));
                    }
                    let rec = typed::get::<Asset, _>(s, &key)?;
                    // A pre-cut template becomes nontransferable at the switch.
                    if (rec.kind == chain_tx::asset_ops::kind::TEMPLATE && cx.params.joint_version() != 20)
                        || super::asset::is_test_asset(s, asset, &rec)?
                    {
                        return Err(Fail::field(0x290d, 1));
                    }
                    guard(matches!(rec.kind, chain_tx::asset_ops::kind::TEMPLATE | b::ASSET_WRAPPED), 0x0205)?;
                    return personal::create(
                        s,
                        cx,
                        Lock {
                            principal: p,
                            sender,
                            recipient: address(recipient)?,
                            asset: *asset,
                            amount: *amount,
                            hash: *hash,
                            timeout: *timeout,
                        },
                    );
                }
                tx::Transfer::Claim { lock, secret } if p != ZERO32 => {
                    check_claim(s, cx.params, cx.signer, p, *lock, *secret, cx.block.time_ms)?;
                    return personal::claim(s, cx, lock);
                }
                _ => {}
            }
        }
        return currency::run(s, cx, op);
    }
    let principal = cx.header.principal;
    let now = cx.block.time_ms;
    match op {
        tx::Transfer::Lock { asset, amount, recipient, hash, timeout } => {
            let sender = wallet_address(s, cx.signer, principal, true)?;
            if asset != cx.params.currency_asset {
                cx.meter.add(tx::hashlock_other_asset())?;
                let k = keys::asset(&asset);
                if !chain_state::records::exists(s, &k)? {
                    return Err(Fail::field(0x1002, 1));
                }
                let rec = typed::get::<Asset, _>(s, &k)?;
                if super::asset::is_test_asset(s, &asset, &rec)? {
                    return Err(Fail::field(0x290d, 1));
                }
                #[cfg(any(test, feature = "test-clock"))]
                if personal::selected(cx.params) {
                    guard(matches!(rec.kind, chain_tx::asset_ops::kind::TEMPLATE | b::ASSET_WRAPPED), 0x0205)?;
                    let recipient = address(&recipient)?;
                    let terms = Lock { principal, sender, recipient, asset, amount, hash, timeout };
                    return personal::create(s, cx, terms);
                }
            }
            if timeout <= now || timeout - now < tx::MIN_MS {
                return Err(Fail::field(0x100e, 5));
            }
            let (kind, owner) = if principal == ZERO32 {
                (keys::HolderKind::Address, address_word(&sender))
            } else {
                (keys::HolderKind::Principal, principal)
            };
            if money::balance(s, kind, &owner, &asset)? < amount {
                return Err(Fail::field(0x1007, 2));
            }
            let id = chain_tx::ids::object_id(cx.tx_id, 0, 0x0b03);
            guard(read_lock(s, &id)?.is_none() && held_money::held(s, &id, &asset)? == 0, 0x1004)?;
            let lock = Lock { principal, sender, recipient: address(&recipient)?, asset, amount, hash, timeout };
            if principal == ZERO32 {
                held_money::hold(s, cx.params, &sender, &id, &asset, amount)?;
            } else {
                guard(cx.params.held_money, 0x0107)?;
                money::debit(s, keys::HolderKind::Principal, &principal, &asset, amount)?;
                money::credit(s, held_money::KIND, &id, &asset, amount)?;
            }
            write(s, HASHLOCK, &id, &lock.encode())?;
            queue::add(
                s,
                queue::EXPIRY,
                now,
                Item { kind: tx::HASHLOCK_END, due_time: lock.due()?, object_ref: id, data: vec![] },
            )?;
        }
        tx::Transfer::Claim { lock: id, secret } => {
            let l = check_claim(s, cx.params, cx.signer, principal, id, secret, now)?;
            if l.asset != cx.params.currency_asset {
                #[cfg(any(test, feature = "test-clock"))]
                if personal::selected(cx.params) {
                    return personal::claim(s, cx, &id);
                }
                return Ok(release_to_identity(s, &id, &l, &principal)?);
            }
            let sender = &l.recipient;
            pay(s, &id, &l, sender, cx.block.height)?;
            if let Some(fee) = cx.fee {
                let reserve = fee.claim_reservation();
                if reserve > 0 {
                    if reserve > l.amount {
                        return Err(ExecError::Invariant("hash lock fee exceeds amount").into());
                    }
                    money::debit(s, keys::HolderKind::Address, &address_word(sender), &l.asset, reserve)?;
                    fee.held_back(reserve);
                }
            }
        }
        tx::Transfer::Refund { lock: id } => {
            #[cfg(any(test, feature = "test-clock"))]
            if personal::selected(cx.params) && personal::refund_if_personal(s, cx, &id)? {
                return Ok(());
            }
            let l = read_lock(s, &id)?.ok_or_else(|| Fail::field(0x1002, 1))?;
            wallet_address(s, cx.signer, principal, false)?;
            guard(!retired(l.asset, cx.params), 0x2b0c)?;
            if !finalized(s, cx.params, l.timeout)? {
                return Err(Fail::field(0x2b0b, 1));
            }
            refund(s, &id, &l, cx.block.height)?;
        }
    }
    Ok(())
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    // start_op_work charges direct operations once. Only the asset reads are incremental.
    if matches!(code, tx::OPEN | tx::EXPORT | tx::RECLAIM | tx::RETURN) {
        return nft::run(s, cx, tx::nft(code, body, cx.header, cx.params)?);
    }
    if matches!(code, tx::CALL | tx::VOID) {
        return eth(s, cx, code, body);
    }
    lock_transfer(s, cx, tx::transfer(code, body, cx.header, cx.params)?)
}
pub fn item_cost(_it: &Item) -> u64 {
    5_000
}
pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if tx::person_locks(env.params) && it.kind == tx::HASHLOCK_END {
        let personal = crate::tx::personal_record(s, &it.object_ref)?;
        if personal != (it.data.as_slice() == [1]) {
            return Err(ExecError::Invariant("lock expiry belongs to another family"));
        }
    }
    if tx::person_locks(env.params)
        && it.kind == tx::HASHLOCK_END
        && it.data.as_slice() == [1]
        && it.due_time <= env.block.time_ms
    {
        if personal::expire(s, it, env)? {
            return Ok(());
        }
        return Err(ExecError::Invariant("missing personal lock on expiry"));
    }
    if it.kind != tx::HASHLOCK_END || !it.data.is_empty() || it.due_time > env.block.time_ms {
        return Err(ExecError::Invariant("invalid hash lock expiry"));
    }
    if env.params.rules.joint_19() {
        return currency::expire(s, it, env);
    }
    #[cfg(any(test, feature = "test-clock"))]
    if personal::selected(env.params) && personal::expire(s, it, env)? {
        return Ok(());
    }
    let id = &it.object_ref;
    let Some(l) = read_lock(s, id)? else { return Ok(()) };
    if it.due_time != l.due()? {
        return Err(ExecError::Invariant("hash lock expiry mismatch"));
    }
    if retired(l.asset, env.params) {
        held_money::drop_retired(s, id, &l.asset, &env.params.currency_asset)?;
        return remove(s, HASHLOCK, id);
    }
    refund(s, id, &l, env.block.height)
}

#[cfg(test)]
fn bind_test_person(s: &mut chain_state::state::State, wallet: u8, p: B32) {
    use crate::typed::AddressBinding;
    let address = [wallet; 20];
    typed::put(
        s,
        &keys::principal(&p),
        &Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            wallets: 1,
            handle: format!("user_{wallet}"),
            anchor: address,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        s,
        &keys::address_binding(&address),
        &AddressBinding { principal_id: p, via: AddressBinding::ANCHOR, ..Default::default() },
    )
    .unwrap();
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use crate::consensus::ffg::Finality;
    use crate::handlers::testkit::{cx, BLOCK, NO_ORDINAL, NO_TDH, TX_ID};
    use crate::params::Block;
    use chain_state::state::State;
    use chain_tx::header::TxHeader;
    fn setup() -> (State, Params, B32, u64) {
        let mut s = State::new();
        let p = Params::lone(chain_tx::escrow::opened(Rules::with_later_ops([3; 32]), false));
        money::credit(&mut s, keys::HolderKind::Address, &address_word(&[1; 20]), &p.currency_asset, 100).unwrap();
        let timeout = BLOCK.time_ms + tx::MIN_MS;
        let body = Value::Struct(vec![
            Value::b32(&p.currency_asset),
            Value::Uint(70),
            Value::b32(&address_word(&[2; 20])),
            Value::b32(&tx::secret_hash(&[4; 32])),
            Value::Uint(timeout.into()),
        ]);
        invoke(&mut s, &p, 1, BLOCK.time_ms, tx::CREATE, &body).unwrap();
        (s, p, chain_tx::ids::object_id(&TX_ID, 0, 0x0b03), timeout)
    }
    fn invoke(s: &mut State, p: &Params, a: u8, now: u64, code: u16, body: &Value) -> Result<(), Fail> {
        let h = TxHeader {
            key_type: 1,
            fee_mode: 3,
            key_id: address_word(&[a; 20]),
            not_before: now,
            ..Default::default()
        };
        let signer = Signer::PreIdentity { address: [a; 20] };
        let block = Block { time_ms: now, ..BLOCK };
        run(s, &Cx { block: &block, ..cx(&h, &signer, p) }, code, body)
    }
    fn identity(s: &mut State, p: &Params, a: u8, id: B32, code: u16, body: &Value) -> Result<(), Fail> {
        let h = TxHeader {
            principal: id,
            key_type: 1,
            key_id: address_word(&[a; 20]),
            fee_mode: 3,
            not_before: BLOCK.time_ms,
            ..Default::default()
        };
        run(s, &cx(&h, &Signer::Wallet { address: [a; 20] }, p), code, body)
    }
    #[test]
    fn noncurrency_lock_binds_claim_to_wallet_and_refunds_once() {
        use chain_state::keys::HolderKind::Principal as Holder;
        let mut s = State::new();
        let p = Params::lone(chain_tx::escrow::opened(Rules::with_later_ops([3; 32]), false));
        let (sender, recipient, asset) = ([31; 32], [32; 32], [40; 32]);
        bind_test_person(&mut s, 1, sender);
        let t = BLOCK.time_ms + tx::MIN_MS;
        let create = Value::Struct(vec![
            Value::b32(&asset),
            Value::Uint(70),
            Value::b32(&address_word(&[2; 20])),
            Value::b32(&tx::secret_hash(&[4; 32])),
            Value::Uint(t.into()),
        ]);
        assert_eq!(tx::asset_work(tx::CREATE, &create, &p), 3000);
        assert_eq!(identity(&mut s, &p, 1, sender, tx::CREATE, &create), Err(Fail::field(0x1002, 1)));
        typed::put(
            &mut s,
            &keys::asset(&asset),
            &Asset {
                kind: chain_tx::asset_ops::kind::TEMPLATE,
                controller: sender,
                decimals: 18,
                issued: 100,
                cap: 100,
                symbol: "LOCK".into(),
                ..Default::default()
            },
        )
        .unwrap();
        money::credit(&mut s, Holder, &sender, &asset, 100).unwrap();
        use crate::numbers;
        let mut switched = s.copy_full();
        for id in [p.currency_asset, asset, chain_tx::ids::asset_6529()] {
            numbers::assign(&mut switched, numbers::kind::ASSET, &ZERO32, &id, 0).unwrap();
        }
        let mut real = p.rules.clone();
        real.currency_asset = chain_tx::ids::asset_6529();
        let roots = switched.roots();
        assert_eq!(
            identity(&mut switched, &Params::lone(real), 1, sender, tx::CREATE, &create),
            Err(Fail::field(0x290d, 1))
        );
        assert_eq!(roots, switched.roots());
        identity(&mut s, &p, 1, sender, tx::CREATE, &create).unwrap();
        let id = chain_tx::ids::object_id(&TX_ID, 0, 0x0b03);
        let claim = Value::Struct(vec![Value::b32(&id), Value::b32(&[4; 32])]);
        assert_eq!(invoke(&mut s, &p, 2, BLOCK.time_ms, tx::CLAIM, &claim), Err(Fail::field(0x2b0d, 1)));
        assert_eq!(identity(&mut s, &p, 2, sender, tx::CLAIM, &claim), Err(err(0x2101)));
        assert_eq!(held_money::held(&s, &id, &asset).unwrap(), 70);
        let mut expire = s.copy_full();
        bind_test_person(&mut s, 2, recipient);
        identity(&mut s, &p, 2, recipient, tx::CLAIM, &claim).unwrap();
        assert_eq!(money::balance(&s, Holder, &recipient, &asset).unwrap(), 70);
        assert_eq!(money::balance(&s, Holder, &sender, &asset).unwrap(), 30);
        assert_eq!(identity(&mut s, &p, 2, recipient, tx::CLAIM, &claim), Err(Fail::field(0x2b08, 1)));
        let due = t + tx::GRACE_MS;
        let env = Env { block: Block { time_ms: due, ..BLOCK }, params: &p, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        let item = Item { kind: tx::HASHLOCK_END, due_time: due, object_ref: id, data: vec![] };
        run_item(&mut expire, &item, &env).unwrap();
        run_item(&mut expire, &item, &env).unwrap();
        assert_eq!(money::balance(&expire, Holder, &sender, &asset).unwrap(), 100);
        assert_eq!(held_money::held(&expire, &id, &asset).unwrap(), 0);
    }
    fn balance(s: &State, p: &Params, a: u8) -> u128 {
        money::balance(s, keys::HolderKind::Address, &address_word(&[a; 20]), &p.currency_asset).unwrap()
    }
    #[test]
    fn claim_rejects_foreign_wallet_and_wrong_secret() {
        let (mut s, p, id, t) = setup();
        let claim = Value::Struct(vec![Value::b32(&id), Value::b32(&[4; 32])]);
        assert_eq!(balance(&s, &p, 1), 30);
        let before = s.roots();
        assert_eq!(invoke(&mut s, &p, 1, t, tx::CLAIM, &claim), Err(Fail::field(0x2b08, 1)));
        assert_eq!(
            invoke(&mut s, &p, 2, t, tx::CLAIM, &Value::Struct(vec![Value::b32(&id), Value::b32(&[8; 32])])),
            Err(Fail::field(0x2b0a, 2))
        );
        assert_eq!(invoke(&mut s, &p, 2, t + tx::GRACE_MS, tx::CLAIM, &claim), Err(Fail::field(0x2b09, 1)));
        assert_eq!(s.roots(), before);
        invoke(&mut s, &p, 2, t + tx::GRACE_MS - 1, tx::CLAIM, &claim).unwrap();
        assert_eq!(invoke(&mut s, &p, 2, t + tx::GRACE_MS - 1, tx::CLAIM, &claim), Err(Fail::field(0x2b08, 1)));
        assert_eq!(balance(&s, &p, 2), 70);
        assert_eq!(held_money::held(&s, &id, &p.currency_asset).unwrap(), 0);
    }
    #[test]
    fn refund_waits_for_finality() {
        let (mut s, p, id, t) = setup();
        let refund = Value::Struct(vec![Value::b32(&id)]);
        assert_eq!(invoke(&mut s, &p, 3, t, tx::REFUND, &refund), Err(Fail::field(0x2b0b, 1)));
        let mut f = Finality::default();
        f.finalized.epoch = p.epochs.epoch_at(t - 1) + 1;
        typed::put(&mut s, &keys::finality(), &f).unwrap();
        invoke(&mut s, &p, 3, t + tx::GRACE_MS, tx::REFUND, &refund).unwrap();
        assert_eq!(balance(&s, &p, 1), 100);
        assert_eq!(balance(&s, &p, 3), 0);
    }
    #[test]
    fn retired_expiry_never_pays_current_currency() {
        let (mut s, p, id, t) = setup();
        let mut r = p.rules.clone();
        r.currency_asset = chain_tx::ids::asset_6529();
        typed::put(
            &mut s,
            &keys::asset(&p.currency_asset),
            &Asset { kind: 1, decimals: 18, issued: 100, ..Default::default() },
        )
        .unwrap();
        let next = Params::lone(r);
        let due = t + tx::GRACE_MS;
        let env =
            Env { block: Block { time_ms: due, ..BLOCK }, params: &next, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        let item = Item { kind: tx::HASHLOCK_END, due_time: due, object_ref: id, data: vec![] };
        assert_eq!(invoke(&mut s, &next, 1, t, tx::REFUND, &Value::Struct(vec![Value::b32(&id)])), Err(err(0x2b0c)));
        assert_eq!(
            invoke(&mut s, &next, 2, t, tx::CLAIM, &Value::Struct(vec![Value::b32(&id), Value::b32(&[4; 32])])),
            Err(err(0x2b0c))
        );
        run_item(&mut s, &item, &env).unwrap();
        run_item(&mut s, &item, &env).unwrap();
        assert_eq!(typed::get::<Asset, _>(&s, &keys::asset(&p.currency_asset)).unwrap().burned, 70);
        assert!(read_lock(&s, &id).unwrap().is_none());
        assert_eq!(held_money::held(&s, &id, &p.currency_asset).unwrap(), 0);
        assert_eq!((balance(&s, &next, 1), balance(&s, &next, 2), balance(&s, &p, 1)), (0, 0, 30));
    }
    #[test]
    fn expiry_refunds_once() {
        let (mut s, p, id, t) = setup();
        let due = t + tx::GRACE_MS;
        let env = Env { block: Block { time_ms: due, ..BLOCK }, params: &p, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        let mut item = Item { kind: tx::HASHLOCK_END, due_time: due - 1, object_ref: id, data: vec![] };
        assert!(run_item(&mut s, &item, &env).is_err());
        item.due_time = due;
        run_item(&mut s, &item, &env).unwrap();
        run_item(&mut s, &item, &env).unwrap();
        assert_eq!(balance(&s, &p, 1), 100);
    }
}

use crate::typed::{OutboxEntry, OutboxState, Principal};
use chain_tx::hash::uint_word;

#[derive(Clone, Copy)]
struct Lane {
    next: u64,
    register: u16,
    previous: u64,
}
fn lane(s: &dyn StateView, issuer: &B32, line: &[u8; 20]) -> Result<Option<Lane>, ExecError> {
    let id = [issuer.as_slice(), &address_word(line)].concat();
    let Some(raw) = load(s, LANE, &id)? else { return Ok(None) };
    let bad = ExecError::Invariant("outbox lane length");
    if raw.len() != 18 {
        return Err(bad);
    }
    Ok(Some(Lane {
        next: u64::from_be_bytes(raw[..8].try_into().map_err(|_| bad.clone())?),
        register: u16::from_be_bytes(raw[8..10].try_into().map_err(|_| bad.clone())?),
        previous: u64::from_be_bytes(raw[10..].try_into().map_err(|_| bad)?),
    }))
}
struct Issuer {
    kind: u8,
    id: B32,
    policy: B32,
    origin: B32,
}
fn issue_call(s: &mut dyn StateWrite, cx: &Cx<'_>, auth: Issuer, call: tx::Call) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let now = cx.block.time_ms / 1000;
    let issuer = auth.id;
    if call.after > now + u64::from(r.outbox_notice_max_sec) {
        return Err(Fail::field(0x2d02, 10));
    }
    guard(outbox::count(s)? < ob::LIST_MAX, 0x2d01)?;
    let lane = match lane(s, &issuer, &call.line)? {
        Some(l) => l,
        None => Lane {
            next: 0,
            previous: 0,
            register: bridge::contract(s, &call.line)?.map_or(r.outbox_open_register, |c| c.open_register),
        },
    };
    guard(lines::register_live(s, lane.register)?, 0x2d08)?;
    if call.seq != u64::MAX && call.seq != lane.next {
        return Err(Fail::field(0x2d03, 13));
    }
    let next = lane.next.checked_add(1).ok_or_else(|| err(0x2d01))?;
    let expires_at = (now.max(call.after) + u64::from(call.notice) + u64::from(call.window)).max(lane.previous);
    let fields = EntryFields {
        issuer_kind: auth.kind,
        issuer,
        policy_hash: auth.policy,
        line: call.line,
        seq: lane.next,
        kind: ob::kind::CALL,
        data_hash: call.payload(lane.previous),
        not_before: call.after,
        notice_sec: call.notice,
        expires_at,
        origin: auth.origin,
    };
    let register = lines::line(s, lane.register)?.ok_or_else(|| err(0x2d08))?;
    // The unordered append supplies the count, deadline and expiry item. Commit the lane sequence before the block collects entry IDs.
    let append = outbox::Append { fields, register_line: lane.register, hook_ref: ZERO32 };
    let (idx, _) = outbox::append(s, r, &append, cx.block.time_ms)?;
    let k = keys::outbox_entry(idx);
    let mut e = typed::get::<OutboxEntry, _>(s, &k)?;
    e.seq = lane.next;
    e.prev_expires_at = lane.previous;
    e.entry_id = ob::entry_id(&r.network_id, r.eth_chain_id, idx, &append.fields, &register.account);
    typed::put(s, &k, &e)?;
    write(
        s,
        LANE,
        &[issuer, address_word(&call.line)].concat(),
        &[next.to_be_bytes().as_slice(), &lane.register.to_be_bytes(), &expires_at.to_be_bytes()].concat(),
    )?;
    Ok(())
}
fn void_call(s: &mut dyn StateWrite, cx: &Cx<'_>, auth: Issuer, index: u64, id: B32) -> Result<(), Fail> {
    let k = keys::outbox_entry(index);
    if !chain_state::records::exists(s, &k)? {
        return Err(Fail::field(0x1002, 1));
    }
    let e = typed::get::<OutboxEntry, _>(s, &k)?;
    if e.kind != ob::kind::CALL || e.issuer != auth.id || e.issuer_kind != auth.kind {
        return Err(Fail::field(0x2d04, 1));
    }
    if e.entry_id != id {
        return Err(Fail::field(0x2d04, 2));
    }
    if cx.block.time_ms / 1000 >= e.expires_at {
        return Err(Fail::field(0x100e, 1));
    }
    let n = outbox::count(s)?;
    guard(n < ob::LIST_MAX, 0x2d01)?;
    let r = &cx.params.rules;
    let reg = lines::line(s, e.register_line)?.ok_or_else(|| err(0x2d08))?;
    guard(reg.role == EthLineRole::CONSUMPTION_REGISTER && matches!(reg.state, state::LIVE | state::ENDED), 0x2d08)?;
    let fields = EntryFields {
        issuer_kind: auth.kind,
        issuer: e.issuer,
        policy_hash: auth.policy,
        line: e.line,
        kind: ob::kind::VOID,
        data_hash: Abi::tagged("6529.OutboxVoid.v1")
            .uint(index.into())
            .uint(e.seq.into())
            .bytes32(&id)
            .uint(e.prev_expires_at.into())
            .hash(),
        expires_at: e.expires_at,
        origin: auth.origin,
        ..Default::default()
    };
    let hook_ref = uint_word(index.into());
    if reg.state == state::LIVE {
        outbox::append(s, r, &outbox::Append { fields, register_line: e.register_line, hook_ref }, cx.block.time_ms)?;
    } else {
        guard(e.expires_at <= outbox::last_deadline(s, e.register_line)?, 0x2d08)?;
        let entry_id = ob::entry_id(&r.network_id, r.eth_chain_id, n, &fields, &reg.account);
        let void = OutboxEntry {
            issuer_kind: fields.issuer_kind,
            issuer: fields.issuer,
            policy_hash: fields.policy_hash,
            line: fields.line,
            kind: fields.kind,
            data_hash: fields.data_hash,
            expires_at: fields.expires_at,
            origin: fields.origin,
            register_line: e.register_line,
            entry_id,
            hook_ref,
            ..Default::default()
        };
        typed::put(s, &keys::outbox_entry(n), &void)?;
        typed::put(s, &keys::outbox_state(), &OutboxState { count: n + 1 })?;
        outbox::queue_plain(s, n, cx.block.time_ms, e.expires_at)?;
    }
    Ok(())
}
fn eth(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let action = tx::ethereum(code, body, cx.header, cx.params)?;
    let p = cx.header.principal;
    let Signer::Wallet { address } = cx.signer else { return Err(err(0x0205)) };
    let principal = typed::get::<Principal, _>(s, &keys::principal(&p))?;
    guard(
        principal.status == Principal::ACTIVE
            && principal.kind == Principal::PERSON
            && crate::policy::bound_to(s, address)? == Some(p),
        0x0205,
    )?;
    // The existing fourth policy class has a different meaning. Never use it to approve a call.
    guard(crate::policy::record_for_handler(s, cx.params, &p)?.is_none() && cx.cosigners.is_empty(), 0x0205)?;
    let auth = Issuer { kind: Principal::PERSON, id: p, policy: ZERO32, origin: *cx.tx_id };
    match action {
        tx::Ethereum::Approve(call) => issue_call(s, cx, auth, call),
        tx::Ethereum::Void(index, id) => void_call(s, cx, auth, index, id),
    }
}

#[cfg(test)]
mod ethereum_tests {
    use super::*;
    use crate::handlers::testkit::{cx, principal, BLOCK};
    use crate::typed::{AddressBinding, EthLine};
    use chain_state::state::State;
    use chain_tx::header::TxHeader;
    #[test]
    fn calls_pin_the_previous_deadline_and_void_the_exact_entry() {
        let mut r = Rules::with_later_ops([8; 32]);
        chain_tx::delivery::set_entry_values(&mut r);
        r.outbox_end_tries = 1;
        r.outbox_open_register = 2;
        let p = Params::lone(r);
        let mut s = State::new();
        let issuer = [7; 32];
        let a = [8; 20];
        typed::put(&mut s, &keys::principal(&issuer), &principal()).unwrap();
        let h =
            TxHeader { principal: issuer, key_id: address_word(&a), key_type: 1, fee_mode: 3, ..Default::default() };
        let signer = Signer::Wallet { address: a };
        let c = cx(&h, &signer, &p);
        let mut reg = EthLine {
            state: state::LIVE,
            account: [9; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            ..Default::default()
        };
        typed::put(&mut s, &keys::eth_line(2), &reg).unwrap();
        let call = |seq: u64, window: u32| {
            Value::Struct(vec![
                Value::Bytes(vec![2; 20]),
                Value::Bytes(vec![3; 20]),
                Value::Bytes(vec![4; 20]),
                Value::b32(&ZERO32),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(30_000),
                Value::b32(&chain_tx::hash::keccak256(&[10, 20])),
                Value::Bytes(vec![10, 20]),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(window.into()),
                Value::Uint(seq.into()),
            ])
        };
        assert_eq!(run(&mut s, &c, tx::CALL, &call(0, 172_800)), Err(err(0x0205)));
        typed::put(
            &mut s,
            &keys::address_binding(&a),
            &AddressBinding { principal_id: issuer, via: AddressBinding::ANCHOR, ..Default::default() },
        )
        .unwrap();
        run(&mut s, &c, tx::CALL, &call(0, 172_800)).unwrap();
        let before = s.roots();
        assert_eq!(run(&mut s, &c, tx::CALL, &call(0, 86_400)), Err(Fail::field(0x2d03, 13)));
        assert_eq!(before, s.roots());
        run(&mut s, &c, tx::CALL, &call(u64::MAX, 86_400)).unwrap();
        let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(1)).unwrap();
        assert_eq!(e.seq, 1);
        assert_eq!(e.expires_at, BLOCK.time_ms / 1000 + 172_800);
        assert_eq!(e.prev_expires_at, e.expires_at);
        let void = |id: &B32| Value::Struct(vec![Value::Uint(1), Value::b32(id)]);
        assert_eq!(run(&mut s, &c, tx::VOID, &void(&[7; 32])), Err(Fail::field(0x2d04, 2)));
        let proposal = [42; 32];
        assert_eq!(run_network(&mut s, &c, tx::CALL, &call(0, 86400), &proposal), Err(err(0x2d05)));
        assert_eq!(run_network(&mut s, &c, tx::VOID, &void(&e.entry_id), &proposal), Err(Fail::field(0x2d04, 1)));
        reg.state = state::ENDED;
        typed::put(&mut s, &keys::eth_line(2), &reg).unwrap();
        run(&mut s, &c, tx::VOID, &void(&e.entry_id)).unwrap();
        let v = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(2)).unwrap();
        assert_eq!((v.kind, v.hook_ref, v.expires_at), (2, uint_word(1), e.expires_at));
        assert_eq!(typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(1)).unwrap(), e);
    }

    // Handler-level fixtures only. Each state is synthetic. Exercise a NETWORK
    // call and cancellation after the outer proposal has already been accepted.
    mod network_cancellation {
        use super::*;

        fn params() -> Params {
            let mut r = Rules::with_later_ops([8; 32]);
            chain_tx::delivery::set_entry_values(&mut r);
            r.outbox_open_register = 2;
            r.outbox_end_tries = 1;
            Params::lone(r)
        }
        fn call(sequence: u64, window: u32, notice: u64) -> Value {
            Value::Struct(vec![
                Value::Bytes(vec![2; 20]),
                Value::Bytes(vec![3; 20]),
                Value::Bytes(vec![4; 20]),
                Value::b32(&ZERO32),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(30_000),
                Value::b32(&chain_tx::hash::keccak256(&[10, 20])),
                Value::Bytes(vec![10, 20]),
                Value::Uint(0),
                Value::Uint(notice.into()),
                Value::Uint(window.into()),
                Value::Uint(sequence.into()),
            ])
        }
        fn void(index: u64, id: B32) -> Value {
            Value::Struct(vec![Value::Uint(index.into()), Value::b32(&id)])
        }
        fn read_back(s: &State, r: &Rules, i: u64) -> OutboxEntry {
            let e = typed::get::<OutboxEntry, _>(s, &keys::outbox_entry(i)).unwrap();
            let register = lines::line(s, e.register_line).unwrap().unwrap();
            assert_eq!(register.role, EthLineRole::CONSUMPTION_REGISTER);
            let f = EntryFields {
                issuer_kind: e.issuer_kind,
                issuer: e.issuer,
                policy_hash: e.policy_hash,
                line: e.line,
                seq: e.seq,
                kind: e.kind,
                data_hash: e.data_hash,
                not_before: e.not_before,
                notice_sec: e.notice_sec,
                expires_at: e.expires_at,
                origin: e.origin,
            };
            assert_eq!(e.entry_id, ob::entry_id(&r.network_id, r.eth_chain_id, i, &f, &register.account));
            assert_eq!(e.issuer_kind, ob::ISSUER_SYSTEM);
            assert_eq!(e.issuer, network::account());
            assert_ne!(e.policy_hash, ZERO32);
            assert_eq!(e.policy_hash, network::policy_hash(r));
            e
        }
        fn setup(c: &Cx<'_>) -> (State, EthLine, OutboxEntry) {
            let mut s = State::new();
            let reg = EthLine {
                account: [9; 20],
                role: EthLineRole::CONSUMPTION_REGISTER,
                state: state::LIVE,
                ..Default::default()
            };
            typed::put(&mut s, &keys::eth_line(2), &reg).unwrap();
            let before = s.roots();
            assert_eq!(run_network(&mut s, c, tx::CALL, &call(0, 172800, NOTICE - 1), &[10; 32]), Err(err(0x2d05)));
            assert_eq!(s.roots(), before);
            run_network(&mut s, c, tx::CALL, &call(0, 172800, NOTICE), &[11; 32]).unwrap();
            run_network(&mut s, c, tx::CALL, &call(1, 86400, NOTICE), &[12; 32]).unwrap();
            let a = read_back(&s, &c.params.rules, 0);
            let b = read_back(&s, &c.params.rules, 1);
            assert_eq!(a.expires_at, BLOCK.time_ms / 1000 + NOTICE + 172800);
            assert_eq!((b.kind, b.seq, b.notice_sec), (ob::kind::CALL, 1, NOTICE as u32));
            assert_eq!((b.prev_expires_at, b.expires_at), (a.expires_at, a.expires_at));
            assert_eq!((a.origin, b.origin), ([11; 32], [12; 32]));
            assert_eq!(outbox::last_deadline(&s, 2).unwrap(), a.expires_at);
            (s, reg, b)
        }
        fn round_trip(status: u8) -> OutboxEntry {
            let p = params();
            let h = TxHeader::default();
            let signer = Signer::Wallet { address: [8; 20] };
            let c = cx(&h, &signer, &p);
            let (mut s, mut reg, b) = setup(&c);
            reg.state = status;
            typed::put(&mut s, &keys::eth_line(2), &reg).unwrap();
            let cancel = void(1, b.entry_id);
            run_network(&mut s, &c, tx::VOID, &cancel, &[13; 32]).unwrap();
            let v = read_back(&s, &p.rules, 2);
            assert_eq!((v.kind, v.register_line, v.line), (ob::kind::VOID, 2, b.line));
            assert_eq!((v.origin, v.hook_ref, v.expires_at), ([13; 32], uint_word(1), b.expires_at));
            assert_eq!((v.seq, v.prev_expires_at, v.not_before, v.notice_sec), (0, 0, 0, 0));
            assert_eq!(
                v.data_hash,
                Abi::tagged("6529.OutboxVoid.v1")
                    .uint(1u64.into())
                    .uint(b.seq.into())
                    .bytes32(&b.entry_id)
                    .uint(b.prev_expires_at.into())
                    .hash()
            );
            assert_eq!(read_back(&s, &p.rules, 1), b);
            // Two proposals can ask to cancel the same entry. This is explicitly
            // allowed. Neither request changes the original call or lane.
            run_network(&mut s, &c, tx::VOID, &cancel, &[14; 32]).unwrap();
            let second = read_back(&s, &p.rules, 3);
            assert_eq!(second.origin, [14; 32]);
            assert_ne!(second.entry_id, v.entry_id);
            assert_eq!((second.data_hash, second.hook_ref), (v.data_hash, v.hook_ref));
            assert_eq!(read_back(&s, &p.rules, 1), b);
            assert_eq!(outbox::count(&s).unwrap(), 4);
            let l = lane(&s, &network::account(), &b.line).unwrap().unwrap();
            assert_eq!((l.next, l.register, l.previous), (2, 2, b.expires_at));
            assert_eq!(outbox::last_deadline(&s, 2).unwrap(), b.expires_at);
            v
        }
        #[test]
        fn live_register_preserves_proposal_and_policy() {
            round_trip(state::LIVE);
        }
        #[test]
        fn ended_register_yields_same_record_as_live() {
            assert_eq!(round_trip(state::ENDED), round_trip(state::LIVE));
        }

        #[test]
        fn missing_wrong_or_expired_target_preserves_state() {
            let p = params();
            let h = TxHeader::default();
            let signer = Signer::Wallet { address: [8; 20] };
            let mut c = cx(&h, &signer, &p);
            let (mut s, mut reg, b) = setup(&c);
            let wrong = [15; 32];
            let before = s.roots();
            assert_eq!(run_network(&mut s, &c, tx::VOID, &void(2, wrong), &[13; 32]), Err(Fail::field(0x1002, 1)));
            assert_eq!(run_network(&mut s, &c, tx::VOID, &void(1, wrong), &[13; 32]), Err(Fail::field(0x2d04, 2)));
            assert_eq!(s.roots(), before);
            reg.state = state::DRAINED;
            typed::put(&mut s, &keys::eth_line(2), &reg).unwrap();
            let before = s.roots();
            let target = void(1, b.entry_id);
            assert_eq!(run_network(&mut s, &c, tx::VOID, &target, &[13; 32]), Err(err(0x2d08)));
            let expired = crate::params::Block { time_ms: b.expires_at * 1000, ..BLOCK };
            c.block = &expired;
            assert_eq!(run_network(&mut s, &c, tx::VOID, &void(1, wrong), &[13; 32]), Err(Fail::field(0x2d04, 2)));
            assert_eq!(run_network(&mut s, &c, tx::VOID, &target, &[13; 32]), Err(Fail::field(0x100e, 1)));
            assert_eq!(s.roots(), before);
        }
        #[test]
        fn only_the_original_issuer_can_cancel_a_call() {
            let p = params();
            let h = TxHeader::default();
            let signer = Signer::Wallet { address: [8; 20] };
            let c = cx(&h, &signer, &p);
            let (mut s, _, b) = setup(&c);
            let before = s.roots();
            for (kind, id) in [(ob::ISSUER_SYSTEM, [7; 32]), (Principal::PERSON, network::account())] {
                let auth = Issuer { kind, id, policy: ZERO32, origin: [13; 32] };
                assert_eq!(void_call(&mut s, &c, auth, 1, b.entry_id), Err(Fail::field(0x2d04, 1)));
            }
            assert_eq!(s.roots(), before);
            run_network(&mut s, &c, tx::VOID, &void(1, b.entry_id), &[13; 32]).unwrap();
            let v = read_back(&s, &p.rules, 2);
            let before = s.roots();
            assert_eq!(run_network(&mut s, &c, tx::VOID, &void(2, v.entry_id), &[14; 32]), Err(Fail::field(0x2d04, 1)));
            assert_eq!(s.roots(), before);
        }
    }
}
