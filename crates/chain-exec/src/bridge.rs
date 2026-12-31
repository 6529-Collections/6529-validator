//! Rule version 18's bridge (P61 1.26, "Bridge"): lines made from
//! a release's keys at slot processing, BRIDGE_LOCK, BRIDGE_BURN and
//! BRIDGE_REFUND, the gateway's and the escrows' events (roles 5 and 4),
//! limit reports, the outbox hook `on_outbox_end`, and
//! `bridge_code_changed`.
//!
//! **Money lives at addresses.** A lock and a burn spend the signing
//! wallet's own `Balance[(2, a, asset)]`; a return and a credited deposit
//! credit an address, with its ADDRESS number if it has none; the line's
//! lock is `Balance[(21, lineId, asset)]`. The supply equations hold after
//! every handler, event and hook:
//!
//! ```text
//! LOCKED, asset X:     lock = out - refunded - in - destroyed;  Asset[X].burned rises by exactly destroyed
//! ESCROWED, asset B:   lock = out - refunded - executed;  Asset[B].issued = in;  Asset[B].burned = executed;
//!                      every Balance of B, summed, = in - executed
//! ```
//!
//! **Event words** (P61 "Event words: one rule for every line role", the
//! reference at the writer's round 1): each 32-byte word is an unsigned
//! integer inside its declared type; a `seq` topic above a uint64 is a
//! fault with nothing else changed ("malformed seq"); a data word out of
//! type, or a zero sender, makes a `Burned` record malformed (check 3) and
//! skips a `Deposited` for reason 6 MALFORMED, before every other reason.
//! A sender is a non-zero address word: 12 zero bytes and a non-zero
//! address. A DESTROY that names a recipient is counted in `faults`.

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::bridge::{self as b, burn_class, kind, limit, skip, status, Minimums, AMOUNT_MAX};
use chain_tx::bridge_ops::{recipient_address, BridgeBurn, BridgeLock, BridgeRefund};
use chain_tx::codes;
use chain_tx::eth_lines::{role_test, state as line_state, EthEvent, EthLineRole, EventKind};
use chain_tx::hash::{address_word, uint_word, word_address, word_u64, B32, ZERO32};
use chain_tx::outbox::{kind as entry_kind, outcome, settled, EntryFields, ISSUER_SYSTEM};
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;
use chain_tx::work::bridge as w;

use crate::error::{ExecError, Fail};
use crate::eth::lines;
use crate::handlers::Cx;
use crate::signer::Signer;
use crate::typed::{self, Asset, BridgeContract, BridgeLine, BridgeSkip, BridgeState, BridgeTransfer, EthInput};
use crate::{money, numbers, outbox};

/// The lock's holder kind.
pub const LOCK: HolderKind = HolderKind::BridgeLock;

fn invariant(what: &'static str) -> ExecError {
    ExecError::Invariant(what)
}

// ------------------------------------------------------------ reads

/// `BridgeState`, zero before the first line.
pub fn bridge_state<V: StateView + ?Sized>(v: &V) -> Result<BridgeState, ExecError> {
    typed::get::<BridgeState, _>(v, &keys::bridge_state())
}

/// `BridgeLine[lineId]`, or `None`.
pub fn line<V: StateView + ?Sized>(v: &V, line_id: &B32) -> Result<Option<BridgeLine>, ExecError> {
    let k = keys::bridge_line(line_id);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<BridgeLine, _>(v, &k)?))
}

/// `BridgeContract[address word]`, or `None`.
pub fn contract<V: StateView + ?Sized>(v: &V, account: &[u8; 20]) -> Result<Option<BridgeContract>, ExecError> {
    let k = keys::bridge_contract(&address_word(account));
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<BridgeContract, _>(v, &k)?))
}

/// The line's lock: `Balance[(21, lineId, assetId)]`.
pub fn lock_of<V: StateView + ?Sized>(v: &V, line_id: &B32, l: &BridgeLine) -> Result<u128, ExecError> {
    money::balance(v, LOCK, line_id, &l.asset_id)
}

/// Whether a line that is not RETIRED relies on `account`'s contract (the
/// listed contracts' end by entry refuses to end it).
pub fn bridge_in_use<V: StateView + ?Sized>(v: &V, account: &[u8; 20]) -> Result<bool, ExecError> {
    let Some(c) = contract(v, account)? else {
        return Ok(false);
    };
    Ok(line(v, &c.line_id)?.is_some_and(|l| l.status != status::RETIRED))
}

/// `bridge_code_changed(account)`, from 0x0D02 when it marks a listed line
/// of role 4 or 5: the line of the account's contract, unless RETIRED,
/// becomes CHANGED. Two reads and one write.
pub fn bridge_code_changed(s: &mut dyn StateWrite, account: &[u8; 20]) -> Result<(), ExecError> {
    let Some(c) = contract(&*s, account)? else {
        return Ok(());
    };
    let k = keys::bridge_line(&c.line_id);
    let Some(mut l) = line(&*s, &c.line_id)? else {
        return Err(invariant("a BridgeContract with no line"));
    };
    if l.status != status::RETIRED {
        l.status = status::CHANGED;
        typed::put(s, &k, &l)?;
    }
    Ok(())
}

fn minimums(l: &BridgeLine) -> Minimums {
    Minimums { min_amount: l.min_amount, cap: l.cap, remote_min: l.remote_min, in_: l.in_, executed: l.executed }
}

/// `minNow` for the line at the rule set's bridgeMinDivisor.
pub fn min_now(l: &BridgeLine, rules: &Rules) -> u128 {
    b::min_now(l.kind, &minimums(l), rules.bridge_min_divisor)
}

/// A scheduled minimum only matters after its notice period.
pub(crate) fn minimum_at(l: &BridgeLine, rules: &Rules, _now: u64) -> u128 {
    if matches!(rules.joint_version(), 19 | 20)
        && rules.runs(0x010c, 2)
        && l.next_min_from_ms != 0
        && _now >= l.next_min_from_ms
    {
        let mut m = minimums(l);
        m.min_amount = l.next_min;
        return b::min_now(l.kind, &m, rules.bridge_min_divisor);
    }
    min_now(l, rules)
}

/// A setting that fails `rule`: `BridgeState.faults` rises by one (the
/// record written with `lines` 0 if absent), nothing else changes.
fn failed(s: &mut dyn StateWrite, mut st: BridgeState, rule: u8) -> Result<Option<u8>, ExecError> {
    st.faults = st.faults.saturating_add(1);
    typed::put(s, &keys::bridge_state(), &st)?;
    Ok(Some(rule))
}

fn bump_state_faults(s: &mut dyn StateWrite) -> Result<(), ExecError> {
    let mut st = bridge_state(&*s)?;
    st.faults = st.faults.saturating_add(1);
    typed::put(s, &keys::bridge_state(), &st)
}

// ------------------------------------------------------------ making lines

/// What slot processing did with the bridge lines' keys at one slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Made {
    /// Each line tried, with the rule that failed or 0 when made.
    pub lines: Vec<(u16, u8)>,
    /// The work, outside the budget: a read at most 22 a line
    /// (`work::bridge::MAKE_LINE_READS`).
    pub work: u64,
}

/// Slot processing at slot `x` (5.1 step 1): for each entry activating at
/// `x` whose rule set has the bridge, each line i whose `bridgeLine.<i>` or
/// `bridgeLineContracts.<i>` the entry carries, ascending, is tried under
/// the entry's rule set (`make_line`), each on the state the one before
/// left. `height` numbers an ESCROWED line's asset.
pub fn make_lines_at(s: &mut dyn StateWrite, sched: &Schedule, x: u64, height: u64) -> Result<Made, ExecError> {
    let mut out = Made::default();
    for (i, e) in sched.entries().iter().enumerate().skip(1) {
        if e.activation_slot != x {
            continue;
        }
        let rules = sched.rules(i).ok_or(invariant("an entry with no rule set"))?;
        if !rules.bridge() {
            continue;
        }
        let mut set: Vec<u16> = e
            .params
            .iter()
            .filter_map(|(k, _)| {
                chain_tx::params::bridge_line_of_key(*k).or_else(|| chain_tx::params::bridge_contracts_of_key(*k))
            })
            .collect();
        set.sort_unstable();
        set.dedup();
        for n in set {
            if let Some(rule) = make_line(s, rules, n, height)? {
                out.work = out.work.saturating_add(w::MAKE_LINE_READS * rules.prices().read());
                out.lines.push((n, rule));
            }
        }
    }
    Ok(out)
}

/// Line i's setting at an activation: nothing when the line exists or
/// either key is not set (`None`); else the seven rules in order, the
/// first that fails raising `BridgeState.faults` and changing nothing else
/// (`Some(rule)`), or the line made (`Some(0)`).
pub fn make_line(s: &mut dyn StateWrite, rules: &Rules, i: u16, height: u64) -> Result<Option<u8>, ExecError> {
    let lid = b::line_id(i);
    if records::exists(&*s, &keys::bridge_line(&lid))? {
        return Ok(None);
    }
    let key = rules.bridge_line_keys[usize::from(i - 1)];
    let cs = rules.bridge_contracts_keys[usize::from(i - 1)];
    if !key.is_set() || !cs.is_set() {
        return Ok(None);
    }
    let mut st = bridge_state(&*s)?;
    // 1. The next line, within maxBridgeLines.
    if u32::from(i) != st.lines + 1 || i > rules.max_bridge_lines {
        return failed(s, st, 1);
    }
    // 2. One contract a line.
    let [c1, c2, c3] = cs.c;
    if c1 == [0; 20] || c2 != [0; 20] || c3 != [0; 20] {
        return failed(s, st, 2);
    }
    // 3. A kind of 1 LOCKED or 2 ESCROWED, a LIVE listed line of the
    // kind's line role, and no BridgeContract yet.
    let want = match key.kind {
        kind::LOCKED => Some(EthLineRole::W6529_GATEWAY),
        kind::ESCROWED => Some(EthLineRole::ASSET_ESCROW),
        _ => None,
    };
    let live = lines::eth_line_of(&*s, &c1)?.is_some_and(|(_, l)| l.state == line_state::LIVE && Some(l.role) == want);
    if !live || contract(&*s, &c1)?.is_some() {
        return failed(s, st, 3);
    }
    // 4. The status, cap and minimum.
    let divisor = u128::from(rules.bridge_min_divisor.max(1));
    if key.status != status::ACTIVE
        || !(1..=AMOUNT_MAX).contains(&key.cap)
        || !(1..=(key.cap / divisor).max(1)).contains(&key.min_amount)
    {
        return failed(s, st, 4);
    }
    let others: Vec<BridgeLine> =
        (1..=st.lines as u16).filter_map(|j| line(&*s, &b::line_id(j)).transpose()).collect::<Result<_, _>>()?;
    let asset = if key.kind == kind::LOCKED {
        // 5. 18 decimals, an empty symbol (length 0, every byte zero), a
        // token; the currency's asset, which no line of any status has had.
        if key.decimals != 18
            || key.symbol_length != 0
            || key.symbol != [0; 11]
            || key.remote_token == [0; 20]
            || others.iter().any(|o| o.asset_id == rules.currency_asset)
        {
            return failed(s, st, 5);
        }
        rules.currency_asset
    } else {
        // 6. At most 18 decimals, a symbol of its own, a token of its own.
        let Some(sym) = key.symbol_bytes() else {
            return failed(s, st, 6);
        };
        let mut ok = key.decimals <= 18 && b::symbol_ok(sym);
        for o in &others {
            let a = typed::get::<Asset, _>(&*s, &keys::asset(&o.asset_id))?;
            ok &= a.symbol.as_bytes() != sym;
            ok &= !(o.kind == kind::ESCROWED && o.remote_token == address_word(&key.remote_token));
        }
        if !ok {
            return failed(s, st, 6);
        }
        b::asset_of(&lid)
    };
    // 7. The register through which the line's entries are reported is
    // LIVE.
    if !lines::register_live(&*s, rules.outbox_value_register)? {
        return failed(s, st, 7);
    }
    let c1w = address_word(&c1);
    let l = BridgeLine {
        kind: key.kind,
        status: status::ACTIVE,
        asset_id: asset,
        remote_token: address_word(&key.remote_token),
        contracts: vec![c1w],
        seen: vec![0],
        register_line: rules.outbox_value_register,
        cap: key.cap,
        min_amount: key.min_amount,
        line_address: c1w,
        next_index: 1,
        force_address: c1w,
        ..BridgeLine::default()
    };
    typed::put(s, &keys::bridge_line(&lid), &l)?;
    st.lines += 1;
    typed::put(s, &keys::bridge_state(), &st)?;
    let c = BridgeContract {
        line_id: lid,
        index: 0,
        closed_register: rules.outbox_value_register,
        open_register: 0,
        withdrawn: 0,
        last_seen: 0,
    };
    typed::put(s, &keys::bridge_contract(&c1w), &c)?;
    if key.kind == kind::ESCROWED {
        let sym = String::from_utf8(key.symbol_bytes().unwrap_or_default().to_vec())
            .map_err(|_| invariant("a symbol rule 6 let through"))?;
        let a = Asset {
            kind: b::ASSET_WRAPPED,
            decimals: key.decimals,
            cap: AMOUNT_MAX,
            issued: 0,
            burned: 0,
            controller: lid,
            symbol: sym,
        };
        typed::put(s, &keys::asset(&asset), &a)?;
        numbers::assign(s, numbers::kind::ASSET, &ZERO32, &asset, height)?;
    }
    Ok(Some(0))
}

// ------------------------------------------------------------ operations

/// The signing wallet at principal zero: step 5 admits these operations
/// with no other signer.
fn wallet(cx: &Cx<'_>, op: u16) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Unsupported {
            what: "a signer step 5 refuses for a bridge transfer (principal zero alone)",
            code: op,
        })),
    }
}

/// A lock's or a burn's line, checks 1 and 2: the line exists (0x1002) and
/// is of the operation's kind (0x3304).
fn line_of_kind(s: &dyn StateView, line_id: &B32, want: u8) -> Result<BridgeLine, Fail> {
    let l = line(s, line_id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    if l.kind != want {
        return Err(Fail::field(codes::WRONG_LINE_KIND, 1));
    }
    Ok(l)
}

/// The transfer both write: the outbox's entry, then the prepayment, the
/// amount into the lock, `out`, the transfer's number and record. The
/// prepayment is added once the append returns, at its effect 4 (1.25,
/// "The prepayment"): a lock or burn the append refuses (0x2D01, 0x2D08)
/// does not pay it.
#[allow(clippy::too_many_arguments)]
fn transfer(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    lid: &B32,
    mut l: BridgeLine,
    a: &[u8; 20],
    amount: u128,
    recipient: &B32,
    withdraw: bool,
) -> Result<(u64, u64), Fail> {
    let rules = &cx.params.rules;
    let mut st = bridge_state(&*s)?;
    let n = st.transfer_count.checked_add(1).ok_or(invariant("a transfer count past 2^64 - 1"))?;
    let t = cx.block.time_ms / 1_000;
    let exp = t.saturating_add(rules.bridge_window_sec);
    let to = recipient_address(recipient);
    let entry = outbox::Append {
        fields: EntryFields {
            issuer_kind: ISSUER_SYSTEM,
            issuer: *lid,
            policy_hash: b::policy_hash(),
            line: word_address(&l.line_address).ok_or(invariant("a line address not an address word"))?,
            seq: 0,
            kind: if withdraw { entry_kind::WITHDRAW } else { entry_kind::MINT },
            data_hash: b::data_hash(withdraw, lid, n, &to, amount),
            not_before: t,
            notice_sec: 0,
            expires_at: exp,
            origin: *cx.tx_id,
        },
        register_line: l.register_line,
        hook_ref: uint_word(n.into()),
    };
    let (index, _) = outbox::append(s, rules, &entry, cx.block.time_ms)?;
    cx.meter.add(w::prepay(rules))?;
    let aw = address_word(a);
    money::debit(s, HolderKind::Address, &aw, &l.asset_id, amount)?;
    money::credit(s, LOCK, lid, &l.asset_id, amount)?;
    l.out = l.out.checked_add(amount).ok_or(invariant("out past 2^128 after its check"))?;
    typed::put(s, &keys::bridge_line(lid), &l)?;
    st.transfer_count = n;
    typed::put(s, &keys::bridge_state(), &st)?;
    let rec = BridgeTransfer {
        line_id: *lid,
        holder_kind: HolderKind::Address as u8,
        holder: aw,
        amount,
        outbox_index: index,
        expires_at_sec: exp,
    };
    typed::put(s, &keys::bridge_transfer(n), &rec)?;
    Ok((n, index))
}

/// BRIDGE_LOCK (0x1301): checks 1 to 8 in order, then the effects. A
/// handler that fails undoes its writes (5.1), so the debit and the entry
/// are written together or not at all.
pub fn lock(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &BridgeLock) -> Result<(), Fail> {
    let a = wallet(cx, chain_tx::ops::code::BRIDGE_LOCK)?;
    let rules = &cx.params.rules;
    // 1, 2.
    let l = line_of_kind(&*s, &o.line_id, kind::LOCKED)?;
    // 3. ACTIVE, its asset the currency in force.
    if l.status != status::ACTIVE || l.asset_id != rules.currency_asset {
        return Err(Fail::field(codes::LINE_CLOSED, 1));
    }
    // 4. The gateway's line is LIVE.
    let gw = word_address(&l.force_address).ok_or(invariant("a force address not an address word"))?;
    if lines::eth_line_of(&*s, &gw)?.is_none_or(|(_, g)| g.state != line_state::LIVE) {
        return Err(Fail::field(codes::CONTRACT_NOT_LIVE, 1));
    }
    // 5. The minimum.
    if o.amount < minimum_at(&l, rules, cx.block.time_ms) {
        return Err(Fail::field(codes::BELOW_MINIMUM, 2));
    }
    // 6. The cap on the lock, and `out` within a uint128.
    let lk = lock_of(&*s, &o.line_id, &l)?;
    if lk.checked_add(o.amount).is_none_or(|x| x > l.cap) {
        return Err(Fail::field(codes::BRIDGE_CAP, 2));
    }
    if l.out.checked_add(o.amount).is_none() {
        return Err(Fail::field(codes::ARITHMETIC, 2));
    }
    // 7. The wallet's own currency, after the fee reservation.
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &rules.currency_asset)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    // 8. The append, and the effects.
    transfer(s, cx, &o.line_id, l, &a, o.amount, &o.recipient, false)?;
    Ok(())
}

/// BRIDGE_BURN (0x1302): checks 1 to 6, then the effects; the amount waits
/// in the lock until the escrow pays (EXECUTED) or the deadline passes
/// (EXPIRED).
pub fn burn(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &BridgeBurn) -> Result<(), Fail> {
    let a = wallet(cx, chain_tx::ops::code::BRIDGE_BURN)?;
    let rules = &cx.params.rules;
    let l = line_of_kind(&*s, &o.line_id, kind::ESCROWED)?;
    // 3. Not CHANGED: an exit is never closed by a setting.
    if l.status == status::CHANGED {
        return Err(Fail::field(codes::LINE_CLOSED, 1));
    }
    if o.amount < minimum_at(&l, rules, cx.block.time_ms) {
        return Err(Fail::field(codes::BELOW_MINIMUM, 2));
    }
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &l.asset_id)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    if l.out.checked_add(o.amount).is_none() {
        return Err(Fail::field(codes::ARITHMETIC, 2));
    }
    transfer(s, cx, &o.line_id, l, &a, o.amount, &o.recipient, true)?;
    Ok(())
}

/// BRIDGE_REFUND (0x1304): the transfer exists (0x1002); the settle ends
/// its entry (else 0x3305 NOT_EXPIRED); the transfer is gone after it
/// (else 0x3305).
pub fn refund(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &BridgeRefund) -> Result<(), Fail> {
    let k = keys::bridge_transfer(o.n);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let t = typed::get::<BridgeTransfer, _>(&*s, &k)?;
    let (r, _) = outbox::settle(s, t.outbox_index, cx.block.height)?;
    if r != settled::GONE || records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_EXPIRED, 1));
    }
    Ok(())
}

// ------------------------------------------------------------ the hook

/// `on_outbox_end(kind, hookRef, index, outcome)`, exactly once for each
/// entry of kind 3 or 4. It never fails: a transfer that is absent or
/// names another entry is a fault on BridgeState; a RETIRED line's
/// transfer is deleted with nothing moved; EXECUTED counts the mint (the
/// amount stays as backing) or burns the withdrawal from the lock; EXPIRED
/// returns the lesser of the amount and the lock to the holder, any rest
/// `lost`. In each case the transfer is deleted. Its reads are 1.26's:
/// BridgeTransfer and BridgeLine, then for EXECUTED
/// on an ESCROWED line its lock and the Asset (a LOCKED line's neither),
/// for EXPIRED the lock and the holder's Balance, a plain move into
/// `Balance[(2, holder, asset)]` that numbers nothing; BridgeState only to
/// count a fault. `_height` is the outbox's hook signature: no outcome
/// assigns a number.
pub fn on_outbox_end(
    s: &mut dyn StateWrite,
    _kind: u16,
    hook_ref: &B32,
    index: u64,
    how: u8,
    _height: u64,
) -> Result<&'static str, ExecError> {
    let n = match hook_ref[..24].iter().all(|&x| x == 0) {
        true => u64::from_be_bytes(hook_ref[24..].try_into().expect("8 bytes")),
        false => 0,
    };
    let tk = keys::bridge_transfer(n);
    if n == 0 || !records::exists(&*s, &tk)? {
        bump_state_faults(s)?;
        return Ok("fault");
    }
    let t = typed::get::<BridgeTransfer, _>(&*s, &tk)?;
    if t.outbox_index != index {
        bump_state_faults(s)?;
        return Ok("fault");
    }
    let lk = keys::bridge_line(&t.line_id);
    let mut l = line(&*s, &t.line_id)?.ok_or(invariant("a transfer with no line"))?;
    records::remove(s, &tk)?;
    if l.status == status::RETIRED {
        return Ok("retired");
    }
    if how == outcome::EXECUTED {
        l.executed = l.executed.saturating_add(t.amount);
        if l.kind == kind::ESCROWED {
            money::debit(s, LOCK, &t.line_id, &l.asset_id, t.amount)?;
            let ak = keys::asset(&l.asset_id);
            let mut a = typed::get::<Asset, _>(&*s, &ak)?;
            a.burned = a.burned.checked_add(t.amount).ok_or(invariant("an asset's burned past 2^128"))?;
            typed::put(s, &ak, &a)?;
        }
        typed::put(s, &lk, &l)?;
        return Ok("executed");
    }
    let pay = t.amount.min(lock_of(&*s, &t.line_id, &l)?);
    l.refunded = l.refunded.saturating_add(pay);
    if pay > 0 {
        money::debit(s, LOCK, &t.line_id, &l.asset_id, pay)?;
        money::credit(s, HolderKind::Address, &t.holder, &l.asset_id, pay)?;
    }
    if pay < t.amount {
        l.lost = l.lost.saturating_add(t.amount - pay);
        l.fault();
    }
    typed::put(s, &lk, &l)?;
    Ok("refunded")
}

// ------------------------------------------------------------ events

/// A word as an unsigned integer that fits a u128, or `None`.
fn word_u128(w: &[u8]) -> Option<u128> {
    if w.len() != 32 || w[..16].iter().any(|&x| x != 0) {
        return None;
    }
    Some(u128::from_be_bytes(w[16..].try_into().ok()?))
}

/// A word as a uint8.
fn word_u8(w: &[u8]) -> Option<u8> {
    word_u128(w).and_then(|v| u8::try_from(v).ok())
}

/// An address word: 12 zero bytes and a non-zero address.
fn word_addr(w: &[u8]) -> Option<[u8; 20]> {
    let w: B32 = w.try_into().ok()?;
    word_address(&w).filter(|a| *a != [0; 20])
}

fn data_word(ev: &EthEvent, i: usize) -> &[u8] {
    &ev.data[32 * i..32 * i + 32]
}

/// The handler of role 5, a gateway's events: a `Burned` of a LOCKED line
/// not RETIRED releases the lock to the burner (RETURN) or destroys it
/// (DESTROY); a `LimitSet` is a limit report. System work: it never fails
/// the block. What it did.
pub fn on_gateway(
    s: &mut dyn StateWrite,
    account: &[u8; 20],
    ev: &EthEvent,
    height: u64,
) -> Result<&'static str, ExecError> {
    gateway_event(s, account, ev, height, false)
}
pub(crate) fn gateway_event(
    s: &mut dyn StateWrite,
    account: &[u8; 20],
    ev: &EthEvent,
    height: u64,
    successors: bool,
) -> Result<&'static str, ExecError> {
    let Some(c) = contract(&*s, account)? else {
        return Ok("no contract");
    };
    let lk = keys::bridge_line(&c.line_id);
    let mut l = line(&*s, &c.line_id)?.ok_or(invariant("a BridgeContract with no line"))?;
    if l.kind != kind::LOCKED || l.status == status::RETIRED {
        return Ok("not a live LOCKED line");
    }
    let slot = if successors {
        if c.withdrawn != 0 {
            l.fault();
            typed::put(s, &lk, &l)?;
            return Ok("withdrawn");
        }
        let Some(i) = l.contracts.iter().position(|w| *w == address_word(account)) else { return Ok("outside window") };
        i
    } else {
        0
    };
    match role_test(EthLineRole::W6529_GATEWAY, &ev.topics) {
        Some(EventKind::LimitSet) => return limit_report(s, &c.line_id, l, ev, successors.then_some((&c, account))),
        Some(EventKind::Burned) if ev.data_length == 160 && ev.data.len() == 160 => {}
        _ => return Ok("nothing"),
    }
    // 2. The sequence: above `seen`, a gap a fault.
    let Some(seq) = word_u64(&ev.topics[1]) else {
        l.fault();
        typed::put(s, &lk, &l)?;
        return Ok("malformed seq");
    };
    if seq <= l.seen.get(slot).copied().unwrap_or(0) {
        l.fault();
        typed::put(s, &lk, &l)?;
        return Ok("old seq");
    }
    let gap = seq > l.seen.get(slot).copied().unwrap_or(0).saturating_add(1);
    if gap {
        l.fault();
    }
    if slot == 0 {
        l.set_seen0(seq)
    } else {
        *l.seen.get_mut(slot).ok_or(invariant("missing successor sequence"))? = seq;
    }
    // 3. The record's form.
    let cls = word_u8(data_word(ev, 0));
    let amount = word_u128(data_word(ev, 1)).filter(|a| (1..=AMOUNT_MAX).contains(a));
    let rkind = word_u8(data_word(ev, 2));
    let rcp: B32 = data_word(ev, 3).try_into().expect("32 bytes");
    let sender = word_addr(data_word(ev, 4));
    let (Some(cls @ (burn_class::RETURN | burn_class::DESTROY)), Some(amt), Some(rk), Some(sender)) =
        (cls, amount, rkind, sender)
    else {
        l.fault();
        if let Some(a) = amount {
            l.short = l.short.saturating_add(a);
        }
        typed::put(s, &lk, &l)?;
        return Ok("malformed");
    };
    // 4. At most the lock.
    let lock = lock_of(&*s, &c.line_id, &l)?;
    if amt > lock {
        l.short = l.short.saturating_add(amt);
        typed::put(s, &lk, &l)?;
        return Ok("over the lock");
    }
    money::debit(s, LOCK, &c.line_id, &l.asset_id, amt)?;
    if cls == burn_class::DESTROY {
        // A destroy names no recipient; one that does is counted.
        if rk != 0 || rcp != [0; 32] {
            l.fault();
        }
        l.destroyed = l.destroyed.saturating_add(amt);
        let ak = keys::asset(&l.asset_id);
        let mut a = typed::get::<Asset, _>(&*s, &ak)?;
        a.burned = a.burned.checked_add(amt).ok_or(invariant("an asset's burned past 2^128"))?;
        typed::put(s, &ak, &a)?;
        typed::put(s, &lk, &l)?;
        return Ok(if gap { "destroyed after a gap" } else { "destroyed" });
    }
    l.in_ = l.in_.saturating_add(amt);
    if rk != b::RECIPIENT_ADDRESS || rcp != address_word(&sender) {
        l.fault();
    }
    money::credit_unbound(s, &sender, &l.asset_id, amt, height)?;
    typed::put(s, &lk, &l)?;
    Ok(if gap { "returned after a gap" } else { "returned" })
}

/// A `LimitSet` of a line's contract: MINT_TOTAL_CAP on a LOCKED line or
/// DEPOSIT_CAP on an ESCROWED one, at a later position than the cap's,
/// sets the chain's copy of the cap; RECORD_MIN from 1 sets `remoteMin`;
/// anything else nothing. A RETIRED line takes none.
fn limit_report(
    s: &mut dyn StateWrite,
    line_id: &B32,
    mut l: BridgeLine,
    ev: &EthEvent,
    successor: Option<(&BridgeContract, &[u8; 20])>,
) -> Result<&'static str, ExecError> {
    if l.status == status::RETIRED || ev.data.len() != 32 || ev.data_length != 32 {
        return Ok("nothing");
    }
    let (Some(lim), Some(value)) = (word_u8(&ev.topics[1]), word_u128(&ev.data)) else {
        return Ok("nothing");
    };
    let want = if l.kind == kind::LOCKED { limit::MINT_TOTAL_CAP } else { limit::DEPOSIT_CAP };
    let pos = (ev.block_number, ev.log_index);
    let k = keys::bridge_line(line_id);
    if lim == want && value <= AMOUNT_MAX && pos > (l.cap_block, l.cap_log_index) {
        if let Some((c, account)) = successor {
            l.force_index = c.index;
            l.force_address = address_word(account);
            if l.status != status::CHANGED {
                l.register_line = c.closed_register;
                if l.move_index == c.index {
                    l.move_index = 0;
                    l.move_register = 0;
                }
            }
        }
        l.cap = value;
        l.cap_block = pos.0;
        l.cap_log_index = pos.1;
        typed::put(s, &k, &l)?;
        return Ok("cap");
    }
    if successor.is_none_or(|(c, _)| c.index == l.force_index)
        && lim == limit::RECORD_MIN
        && (1..=AMOUNT_MAX).contains(&value)
    {
        l.remote_min = value;
        typed::put(s, &k, &l)?;
        return Ok("minimum");
    }
    Ok("nothing")
}

/// The handler of role 4, an escrow's events: a `Deposited` of the next
/// sequence is credited to the depositor's own address, or skipped for the
/// first reason that holds; a `DepositRefunded` of index 0 deletes its
/// skip; a `LimitSet` is a limit report. System work: it never fails the
/// block. What it did.
pub fn on_escrow(
    s: &mut dyn StateWrite,
    account: &[u8; 20],
    ev: &EthEvent,
    height: u64,
) -> Result<&'static str, ExecError> {
    escrow_event(s, account, ev, height, false)
}
pub(crate) fn escrow_event(
    s: &mut dyn StateWrite,
    account: &[u8; 20],
    ev: &EthEvent,
    height: u64,
    successors: bool,
) -> Result<&'static str, ExecError> {
    let Some(c) = contract(&*s, account)? else {
        return Ok("no contract");
    };
    let lk = keys::bridge_line(&c.line_id);
    let mut l = line(&*s, &c.line_id)?.ok_or(invariant("a BridgeContract with no line"))?;
    if l.kind != kind::ESCROWED {
        return Ok("not ESCROWED");
    }
    let slot = if successors {
        if c.withdrawn != 0 {
            l.fault();
            typed::put(s, &lk, &l)?;
            return Ok("withdrawn");
        }
        let Some(i) = l.contracts.iter().position(|w| *w == address_word(account)) else { return Ok("outside window") };
        i
    } else {
        0
    };
    match role_test(EthLineRole::ASSET_ESCROW, &ev.topics) {
        Some(EventKind::LimitSet) => return limit_report(s, &c.line_id, l, ev, successors.then_some((&c, account))),
        Some(EventKind::DepositRefunded) if ev.data_length == 0 => {
            let r = &ev.topics[1];
            // taker = floor(ref / 2^64), seq = ref mod 2^64.
            let taker = r[23];
            let valid = r[..23].iter().all(|&x| x == 0) && taker <= if successors { c.index } else { 0 };
            let seq = u64::from_be_bytes(r[24..].try_into().expect("8 bytes"));
            let sk = keys::bridge_skip(&c.line_id, taker, seq);
            if valid && records::exists(&*s, &sk)? {
                records::remove(s, &sk)?;
                return Ok("skip deleted");
            }
            return Ok("nothing");
        }
        Some(EventKind::Deposited) if ev.data_length == 160 && ev.data.len() == 160 => {}
        _ => return Ok("nothing"),
    }
    let seq = match word_u64(&ev.topics[1]) {
        Some(q) if Some(q) == l.seen.get(slot).copied().unwrap_or(0).checked_add(1) => q,
        _ => {
            l.fault();
            typed::put(s, &lk, &l)?;
            return Ok("out of sequence");
        }
    };
    if slot == 0 {
        l.set_seen0(seq)
    } else {
        *l.seen.get_mut(slot).ok_or(invariant("missing successor sequence"))? = seq;
    }
    let amount = word_u128(data_word(ev, 0));
    let rkind = word_u8(data_word(ev, 1));
    let rcp: B32 = data_word(ev, 2).try_into().expect("32 bytes");
    let deadline = word_u64(data_word(ev, 3));
    let sender = word_addr(data_word(ev, 4));
    let head =
        typed::get_present::<EthInput, _>(&*s, &keys::eth_input(), "a deposit before the input's opening")?.head.number;
    let ak = keys::asset(&l.asset_id);
    let mut a = typed::get::<Asset, _>(&*s, &ak)?;
    let in_range = amount.filter(|x| (1..=AMOUNT_MAX).contains(x));
    // A word out of its type, or a zero sender: malformed, before every
    // other reason.
    let reason = if amount.is_none() || rkind.is_none() || deadline.is_none() || sender.is_none() {
        skip::MALFORMED
    } else if deadline.is_some_and(|d| head > d) {
        skip::DEADLINE
    } else if rkind != Some(b::RECIPIENT_ADDRESS) || sender.is_none_or(|x| rcp != address_word(&x)) {
        skip::RECIPIENT
    } else if in_range.is_none_or(|x| a.issued.checked_add(x).is_none_or(|t| t > AMOUNT_MAX)) {
        skip::LIMIT
    } else if !lines::register_live(&*s, l.register_line)? {
        skip::REGISTER
    } else if l.status == status::CHANGED {
        skip::CHANGED
    } else {
        0
    };
    if reason != 0 {
        typed::put(
            s,
            &keys::bridge_skip(&c.line_id, if successors { c.index } else { 0 }, seq),
            &BridgeSkip { reason },
        )?;
        if let Some(x) = in_range {
            l.skipped = l.skipped.saturating_add(x);
        }
        typed::put(s, &lk, &l)?;
        return Ok(match reason {
            skip::DEADLINE => "skipped 1",
            skip::RECIPIENT => "skipped 2",
            skip::LIMIT => "skipped 3",
            skip::REGISTER => "skipped 4",
            skip::CHANGED => "skipped 5",
            _ => "skipped 6",
        });
    }
    let (amt, sender) = (in_range.expect("in range"), sender.expect("an address"));
    l.in_ = l.in_.saturating_add(amt);
    a.issued = a.issued.checked_add(amt).ok_or(invariant("issued past the limit it was checked against"))?;
    typed::put(s, &ak, &a)?;
    money::credit_unbound(s, &sender, &l.asset_id, amt, height)?;
    typed::put(s, &lk, &l)?;
    Ok("credited")
}

/// The supply equations of every line (the section's "The supply
/// equations"), for the tests: the broken ones, by line number.
pub fn equations<V: StateView + ?Sized>(v: &V) -> Result<Vec<(u16, &'static str)>, ExecError> {
    let mut bad = Vec::new();
    let st = bridge_state(v)?;
    for i in 1..=st.lines as u16 {
        let lid = b::line_id(i);
        let Some(l) = line(v, &lid)? else {
            bad.push((i, "no record"));
            continue;
        };
        let lk = lock_of(v, &lid, &l)?;
        let gone = |xs: &[u128]| xs.iter().try_fold(0u128, |a, x| a.checked_add(*x));
        let locked = gone(&[l.refunded, l.in_, l.destroyed]).and_then(|g| l.out.checked_sub(g));
        if l.kind == kind::LOCKED && l.status != status::RETIRED && Some(lk) != locked {
            bad.push((i, "LOCKED lock"));
        }
        if l.kind == kind::ESCROWED {
            if Some(lk) != gone(&[l.refunded, l.executed]).and_then(|g| l.out.checked_sub(g)) {
                bad.push((i, "ESCROWED lock"));
            }
            let a = typed::get::<Asset, _>(v, &keys::asset(&l.asset_id))?;
            if a.issued != l.in_ || a.burned != l.executed {
                bad.push((i, "ESCROWED asset"));
            }
        }
    }
    Ok(bad)
}

#[cfg(test)]
mod flow;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        let mut x = [0u8; 32];
        x[31] = 2;
        assert_eq!((word_u8(&x), word_u64(&x), word_u128(&x)), (Some(2), Some(2), Some(2)));
        x[30] = 1;
        assert_eq!(word_u8(&x), None);
        x[15] = 1;
        assert_eq!(word_u128(&x), None);
        assert_eq!(word_addr(&[0; 32]), None);
        assert_eq!(word_addr(&address_word(&[7; 20])), Some([7; 20]));
    }

    /// chain-tx's `word_u64`, which this file reads a uint64 with, reads
    /// what its own copy read before it, `word_u128` then
    /// `u64::try_from`: `word_u128` refuses a word with any of bytes 0 to
    /// 15 set, `try_from` one with any of bytes 16 to 23 set, and bytes 24
    /// to 31 are the value; `word_u64` refuses any of bytes 0 to 23 at
    /// once. Each byte set alone, with and without a value below it, and a
    /// word of another length, read the same both ways.
    #[test]
    fn word_u64_reads_as_word_u128_within_a_u64() {
        let old = |w: &[u8]| word_u128(w).and_then(|v| u64::try_from(v).ok());
        let at = |i: usize, low: u8| {
            let mut w = [0u8; 32];
            w[i] |= 0x80;
            w[31] |= low;
            w
        };
        for w in (0..32).flat_map(|i| [at(i, 0), at(i, 7)]).chain([[0; 32], [0xff; 32]]) {
            assert_eq!(word_u64(&w), old(&w), "{w:02x?}");
        }
        assert_eq!(word_u64(&at(23, 7)), None, "byte 23, the last that must be zero");
        assert_eq!(word_u64(&at(24, 7)), Some(0x8000_0000_0000_0007));
        for w in [&[0u8; 31][..], &[0u8; 33][..]] {
            assert_eq!((word_u64(w), old(w)), (None, None), "{} bytes", w.len());
        }
    }
}
