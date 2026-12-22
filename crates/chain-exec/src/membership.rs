//! Native membership (CHAIN-SPEC 1.14, rule version 6): a wallet joins and
//! leaves an identity by signed operations alone, and its binding moves no
//! money and changes no validator account.
//!
//! - `bind` and `unbind`: 1.14's binding and unbinding, the records 5.7
//!   keeps for a bound wallet (AddressBinding with `cid` zero,
//!   PrincipalAddress, BoundAt, the BOUND_ADDRESS number, `wallets`) and a
//!   change appended to MembershipLog; none of 5.7's other effects (no
//!   balance, claimable, AwardDelivery or incident move, no candidate entry
//!   changed, no policy rewrite).
//! - `write_binding_blind`: the import's binding records with no read (its
//!   unit A, INTERFACES 7.3); the import writes `Principal.wallets`, the
//!   BOUND_ADDRESS counter and the log once per block itself, folding
//!   `typed::MembershipLog::append` in memory.
//! - `rejoin_waits`, `left`: LeftAt, a removed wallet's wait
//!   (`rejoinWaitMs`, a day at row 6).
//! - `lowest_bound`: the anchor IDENTITY_REMOVE moves to.
//!
//! The operations that call them are the handlers' (`handlers::identity`,
//! `handlers::membership`); the import lane's unit writes use
//! `write_binding_blind`.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::numbers;
use crate::typed::{self, AddressBinding, BoundAt, LeftAt, MembershipLog, Principal};

/// AddressBinding `via` of rule version 6 (1.14): bound by the import.
pub const VIA_IMPORTED: u8 = 7;
/// AddressBinding `via` of rule version 6 (1.14): bound by IDENTITY_JOIN.
pub const VIA_JOINED: u8 = 8;

/// MembershipLog as state holds it: all zero while absent (1.14).
pub fn log<V: StateView + ?Sized>(view: &V) -> Result<MembershipLog, ExecError> {
    typed::get::<MembershipLog, _>(view, &keys::membership_log())
}

/// Appends one change to MembershipLog (1.14): `op` BIND or UNBIND of
/// wallet `w` to or from principal `p`.
pub fn log_append(s: &mut dyn StateWrite, op: u8, p: &B32, w: &[u8; 20]) -> Result<(), ExecError> {
    let next = log(&*s)?.append(op, p, w).ok_or(ExecError::Invariant("a membership log past its counters"))?;
    typed::put(s, &keys::membership_log(), &next)
}

/// Binds `w` to `p` under native membership (1.14, "Binding"):
/// AddressBinding (p, `via`, `cid` zero, `bound_cycle`, `index` =
/// `wallets`), PrincipalAddress, `BoundAt[(p, index)]`, w's BOUND_ADDRESS
/// number at `height` (kept if w had one in p's scope), `wallets + 1`, a
/// BIND appended to MembershipLog, and `LeftAt[w]` deleted when present.
/// That is all: `Balance[ADDRESS w]`, w's claimable and AwardDelivery stay,
/// no incident moves and no candidate entry changes. The caller has
/// checked w unbound. Under the pTDH row (`ptdh`), p's receiving mask
/// takes w's bit (P65 section 3, `ptdh::mask::bound`). Returns the pTDH
/// records it read, which the operation charges at the present or absent
/// price: none without the row.
pub fn bind(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    bound_cycle: u32,
    height: u64,
    ptdh: bool,
) -> Result<crate::ptdh::mask::Reads, ExecError> {
    crate::bindings::list(s, p, w, via, ZERO32, bound_cycle, height)?;
    let mut reads = crate::ptdh::mask::Reads::default();
    if ptdh {
        let b =
            crate::bindings::binding_of(&*s, w)?.ok_or(ExecError::Invariant("a wallet just bound has no binding"))?;
        reads = crate::ptdh::mask::bound(s, p, w, b.index)?;
    }
    let lk = keys::left_at(w);
    if records::exists(&*s, &lk)? {
        records::remove(s, &lk)?;
    }
    log_append(s, MembershipLog::BIND, p, w)?;
    Ok(reads)
}

/// Binds `w`, which a merge's start has just unbound from q, to `p` (P61,
/// "Identity merges", effect 3): as `bind` binds, but with `via` 5 MERGED,
/// `cid` kept from its binding to q, `boundCycle` the caller's (the merge's
/// TDH cycle, `merges::start`), and no LeftAt read,
/// written or deleted, since both sides signed and no wait starts. A BIND
/// is appended to MembershipLog after the UNBIND `unbind` wrote. Returns
/// the pTDH records it read, as `bind` does.
pub fn bind_merged(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    cid: B32,
    bound_cycle: u32,
    height: u64,
    ptdh: bool,
) -> Result<crate::ptdh::mask::Reads, ExecError> {
    crate::bindings::list(s, p, w, AddressBinding::MERGED, cid, bound_cycle, height)?;
    let mut reads = crate::ptdh::mask::Reads::default();
    if ptdh {
        let b =
            crate::bindings::binding_of(&*s, w)?.ok_or(ExecError::Invariant("a wallet just bound has no binding"))?;
        reads = crate::ptdh::mask::bound(s, p, w, b.index)?;
    }
    log_append(s, MembershipLog::BIND, p, w)?;
    Ok(reads)
}

/// Unbinds `w` from `p` under native membership (1.14, "Unbinding"): its
/// AddressBinding and PrincipalAddress go, it leaves BoundAt by swap as 5.7
/// does, `wallets - 1`, and an UNBIND is appended to MembershipLog. No
/// incident moves and p's policy is not rewritten (no policy opens in rule
/// version 6; `unbind_under` rewrites it under identity policies). Its
/// numbers, Nonce records and Receivable stay. Under the pTDH row
/// (`Rules::ptdh`), p's receiving mask follows BoundAt's swap (P65 section
/// 3, `ptdh::mask::unbound`), and under the validator seat
/// (`Rules::validator_seat`) p's seat goes when it names w
/// (`validator_seat::unbound`): `unbind_under` with no policy rule. Returns
/// the pTDH records it read, as `bind` does.
pub fn unbind(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    rules: &Rules,
) -> Result<crate::ptdh::mask::Reads, ExecError> {
    unbind_under(s, p, w, rules, None).map(|u| u.ptdh)
}

/// What an unbinding under native membership read beyond its own records,
/// for the caller's meter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unbound {
    /// The pTDH row's reads (`ptdh::mask::unbound`).
    pub ptdh: crate::ptdh::mask::Reads,
    /// 1.9's unbinding rule's member bindings.
    pub bindings: u64,
    /// The validator seat's read of ValidatorSeat[p]
    /// (`validator_seat::unbound`), 0 without it.
    pub seat: u64,
}

/// `unbind`, and under identity policies (`Rules::identity_policies`,
/// `policies_at` the block's time) 1.9's unbinding rule for p's policy at
/// that time (`bindings::policy_unbound`), after w has left BoundAt: a
/// policy in force that names w becomes ALL over its members still bound
/// (the record deleted when none is), a pending change that names w goes.
/// So a policy never names a wallet that cannot sign for p. Then, under
/// the validator seat (`Rules::validator_seat`), p's seat goes when its
/// account is w or when the rule has just deleted p's policy
/// (`validator_seat::unbound`). Every unbinding of native membership comes
/// here, so none skips the seat. Returns the pTDH reads, as `unbind` does,
/// the policy's other members' bindings the rule read and the seat's read,
/// which the operation charges at the read price; with `policies_at`
/// `None`, no binding read.
pub fn unbind_under(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    rules: &Rules,
    policies_at: Option<u64>,
) -> Result<Unbound, ExecError> {
    let mut reads = crate::ptdh::mask::Reads::default();
    if rules.ptdh() {
        let b =
            crate::bindings::binding_of(&*s, w)?.ok_or(ExecError::Invariant("unbinding a wallet with no binding"))?;
        let last =
            principal(&*s, p)?.wallets.checked_sub(1).ok_or(ExecError::Invariant("unbinding from no wallets"))?;
        reads = crate::ptdh::mask::unbound(s, p, b.index, last)?;
    }
    crate::bindings::unlist(s, p, w)?;
    log_append(s, MembershipLog::UNBIND, p, w)?;
    let (bindings, policy_gone) = match policies_at {
        Some(now_ms) => crate::bindings::policy_unbound(s, p, w, now_ms)?,
        None => (0, false),
    };
    let seat = if rules.validator_seat() { crate::validator_seat::unbound(s, p, w, policy_gone)? } else { 0 };
    Ok(Unbound { ptdh: reads, bindings, seat })
}

/// The import's binding of `w` to `p` at BoundAt `index` (INTERFACES 7.3,
/// unit A): `AddressBinding[w] = (p, via, zero, 0, index)`,
/// `PrincipalAddress[(p, w)]`, `BoundAt[(p, index)] = (w)` and w's
/// BOUND_ADDRESS number `index + 1` in p's scope at `height`, written
/// blind: the import's gate guarantees every key absent, so nothing is
/// read. The caller writes `Principal.wallets`, `NumberCounter[(5, p)]` and
/// the log.
pub fn write_binding_blind(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    index: u8,
    height: u64,
) -> Result<(), ExecError> {
    typed::put(
        s,
        &keys::address_binding(w),
        &AddressBinding { principal_id: *p, via, cid: ZERO32, bound_cycle: 0, index },
    )?;
    records::write(s, &keys::principal_address(p, w), vec![])?;
    typed::put(s, &keys::bound_at(p, index), &BoundAt { address: *w })?;
    numbers::write_blind(s, numbers::kind::BOUND_ADDRESS, p, &address_word(w), u64::from(index) + 1, height)
}

/// `LeftAt[w]`, when w left an identity and has not bound since.
pub fn left<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<LeftAt>, ExecError> {
    let k = keys::left_at(w);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<LeftAt, _>(view, &k)?))
}

/// Whether `w` is in its wait at block time `now_ms` (1.14): it left
/// an identity less than `wait_ms` ago. `into` is the identity it joins:
/// rejoining the one it left has no wait. IDENTITY_CREATE passes `None`.
pub fn rejoin_waits<V: StateView + ?Sized>(
    view: &V,
    w: &[u8; 20],
    into: Option<&B32>,
    now_ms: u64,
    wait_ms: u64,
) -> Result<bool, ExecError> {
    let Some(l) = left(view, w)? else { return Ok(false) };
    if into == Some(&l.from) {
        return Ok(false);
    }
    Ok(u128::from(now_ms) < u128::from(l.left_ms) + u128::from(wait_ms))
}

/// IDENTITY_REMOVE's record of the wallet it removed (1.14): `LeftAt[w] =
/// (now_ms, p)`.
pub fn set_left(s: &mut dyn StateWrite, w: &[u8; 20], now_ms: u64, p: &B32) -> Result<(), ExecError> {
    typed::put(s, &keys::left_at(w), &LeftAt { left_ms: now_ms, from: *p })
}

/// The bound wallet of `p` with the lowest address, read from p's BoundAt
/// list (1.14, IDENTITY_REMOVE of the anchor), and the entries read;
/// `None` with no wallet bound.
pub fn lowest_bound<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<(Option<[u8; 20]>, u64), ExecError> {
    let ws = crate::bindings::bound_wallets(view, p)?;
    Ok((ws.iter().min().copied(), ws.len() as u64))
}

/// Whether principal `p` is an identity a wallet may join or be removed
/// from: a PERSON, ACTIVE. Signer resolution has bound the signer to it.
pub fn principal<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Principal, ExecError> {
    typed::get_present::<Principal, _>(view, &keys::principal(p), "a membership change of no principal")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::Balance;
    use chain_state::keys::HolderKind;
    use chain_state::State;

    const P: B32 = [0xa1; 32];

    fn w(b: u8) -> [u8; 20] {
        [b; 20]
    }

    fn world() -> State {
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w(1), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        s
    }

    #[test]
    fn a_native_binding_moves_no_money_and_logs_each_change() {
        let mut s = world();
        let asset = chain_tx::ids::asset_fake6529();
        let bal = |h: HolderKind, id: &B32| keys::balance(h, id, &asset);
        typed::put(&mut s, &bal(HolderKind::Address, &address_word(&w(2))), &Balance { amount: 7 }).unwrap();
        bind(&mut s, &P, &w(1), AddressBinding::ANCHOR, 0, 9, false).unwrap();
        bind(&mut s, &P, &w(2), VIA_JOINED, 4, 10, false).unwrap();
        let b2 = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w(2))).unwrap();
        assert_eq!(b2, AddressBinding { principal_id: P, via: VIA_JOINED, cid: ZERO32, bound_cycle: 4, index: 1 });
        // N1: the address account keeps its balance; p has none.
        assert_eq!(typed::get::<Balance, _>(&s, &bal(HolderKind::Address, &address_word(&w(2)))).unwrap().amount, 7);
        assert!(!records::exists(&s, &bal(HolderKind::Principal, &P)).unwrap());
        assert_eq!(numbers::number_of(&s, numbers::kind::BOUND_ADDRESS, &P, &address_word(&w(2))), Ok(Some(2)));
        let mut want = MembershipLog::default().append(MembershipLog::BIND, &P, &w(1)).unwrap();
        want = want.append(MembershipLog::BIND, &P, &w(2)).unwrap();
        assert_eq!(log(&s), Ok(want.clone()));
        assert_eq!((want.changes, want.wallets), (2, 2));
        // N2: the first leaves by swap, an UNBIND logged, no money moves.
        unbind(&mut s, &P, &w(1), &chain_tx::rules::Rules::v1([0; 32])).unwrap();
        assert_eq!(crate::bindings::bound_wallets(&s, &P), Ok(vec![w(2)]));
        assert_eq!(typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w(2))).unwrap().index, 0);
        assert_eq!(log(&s), Ok(want.append(MembershipLog::UNBIND, &P, &w(1)).unwrap()));
        assert_eq!(typed::get::<Balance, _>(&s, &bal(HolderKind::Address, &address_word(&w(2)))).unwrap().amount, 7);
    }

    #[test]
    fn the_wait_and_its_end() {
        let mut s = world();
        let q = [0xb2; 32];
        set_left(&mut s, &w(3), 1_000, &P).unwrap();
        let wait = 30 * 86_400_000;
        assert_eq!(rejoin_waits(&s, &w(3), None, 1_000 + wait - 1, wait), Ok(true));
        assert_eq!(rejoin_waits(&s, &w(3), None, 1_000 + wait, wait), Ok(false));
        assert_eq!(rejoin_waits(&s, &w(3), Some(&q), 2_000, wait), Ok(true));
        // Rejoining the identity it left has no wait.
        assert_eq!(rejoin_waits(&s, &w(3), Some(&P), 2_000, wait), Ok(false));
        assert_eq!(rejoin_waits(&s, &w(4), None, 0, wait), Ok(false), "never left");
        // Binding again deletes LeftAt.
        bind(&mut s, &P, &w(3), VIA_JOINED, 0, 3, false).unwrap();
        assert_eq!(left(&s, &w(3)), Ok(None));
    }

    #[test]
    fn the_imports_blind_binding_is_a_native_binding_less_the_reads() {
        // The same records as `bind` at the same index and number, the
        // principal's count and the log being the import's.
        let mut a = world();
        bind(&mut a, &P, &w(5), VIA_IMPORTED, 0, 4, false).unwrap();
        let mut b = world();
        write_binding_blind(&mut b, &P, &w(5), VIA_IMPORTED, 0, 4).unwrap();
        for k in [
            keys::address_binding(&w(5)),
            keys::principal_address(&P, &w(5)),
            keys::bound_at(&P, 0),
            keys::id_to_number(numbers::kind::BOUND_ADDRESS, &P, &address_word(&w(5))),
            keys::number_to_id(numbers::kind::BOUND_ADDRESS, &P, 1),
        ] {
            assert_eq!(a.get(&k).unwrap(), b.get(&k).unwrap());
        }
    }

    #[test]
    fn the_lowest_remaining_address() {
        let mut s = world();
        for x in [w(9), w(4), w(7)] {
            bind(&mut s, &P, &x, VIA_JOINED, 0, 1, false).unwrap();
        }
        assert_eq!(lowest_bound(&s, &P), Ok((Some(w(4)), 3)));
        unbind(&mut s, &P, &w(4), &chain_tx::rules::Rules::v1([0; 32])).unwrap();
        assert_eq!(lowest_bound(&s, &P), Ok((Some(w(7)), 2)));
    }
}
