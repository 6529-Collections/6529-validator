//! Detached approval trial. No release writer of trusted Champion budgets or
//! prices exists. The caller owns authorization, duplicate handling, current
//! SpendWindow, and the outer atomic overlay including any carried payment.
use super::B32;
#[cfg(test)]
use super::{Cx, Fail, StateWrite};
#[cfg(test)]
use crate::params::{Env, Params};
#[cfg(test)]
use chain_tx::codes;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Charge {
    pub champion: B32,
    pub budget: B32,
    pub quote: B32,
    pub op: u16,
    pub term: u32,
    pub revision: u32,
    pub subject: B32,
    pub amount: u128,
}

#[cfg(test)]
const SET: u16 = 0x1112;
#[cfg(test)]
const ACT: u16 = 0x1103;
#[cfg(test)]
const HOLD: u16 = 0x0f20;

#[cfg(test)]
fn denied() -> Fail {
    Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0)
}

#[cfg(test)]
pub(crate) use trial::{check_charge, hold_cap};

#[cfg(test)]
pub(crate) fn charge(s: &mut dyn StateWrite, cx: &Cx<'_>, bill: &Charge) -> Result<(), Fail> {
    if !matches!(bill.op, SET | ACT) || cx.fee.is_some() {
        return Err(denied());
    }
    debit(s, cx.params, cx.block.time_ms, bill)
}

#[cfg(test)]
pub(crate) fn hold(s: &mut dyn StateWrite, env: &Env<'_>, bill: &Charge) -> Result<(), Fail> {
    if bill.op != HOLD {
        return Err(denied());
    }
    debit(s, env.params, env.block.time_ms, bill)
}

// For a previously accepted Scheduled record only. Never call this with
// a proposed operation or untrusted quote id. Admission can refuse unknown
// budgets normally. No release producer exists for this fixture.
#[cfg(test)]
pub(crate) use trial::require_prepaid;

#[cfg(test)]
use trial::debit;
#[cfg(test)]
pub(crate) use trial::{check_current, close_ru, consume, remaining, seed};

// Private catalogue estimate. No schedule activated by this calculation.
#[cfg(test)]
pub(crate) fn ru_price(s: &dyn StateWrite, p: &Params) -> Result<u128, Fail> {
    use crate::typed::{self, FeeMarket};
    use chain_state::{keys, records};
    use chain_tx::rules::{KIND_RU, SECTION_TXS};
    let (id, r) = p.rules.fee_resource(KIND_RU, SECTION_TXS).ok_or_else(denied)?;
    if id != 2 || !matches!(p.rules.joint_version(), 19 | 20) || !p.rules.joint_19() {
        return Err(denied());
    }
    let k = keys::fee_market(id);
    let market = if records::exists(s, &k)? { typed::get::<FeeMarket, _>(s, &k)?.base_fee } else { 0 };
    let price = market.max(r.min_base_fee);
    if price == 0 {
        return Err(denied());
    }
    Ok(price)
}

#[cfg(test)]
pub(crate) fn hold_cost(s: &dyn StateWrite, p: &Params) -> Result<u128, Fail> {
    ru_price(s, p)?.checked_mul(55_450).filter(|v| *v > 0).ok_or_else(|| Fail::field(codes::ARITHMETIC, 0))
}

#[cfg(test)]
mod trial {
    use super::super::{invariant, read, write, KeyBuilder, ZERO32};
    use super::*;
    use crate::{fees, money};
    use chain_state::state::StateView;

    fn budget(id: &B32) -> Vec<u8> {
        KeyBuilder::new(0xe172).u8(1).b32(id).build()
    }
    fn quote(id: &B32) -> Vec<u8> {
        KeyBuilder::new(0xe172).u8(2).b32(id).build()
    }

    // Global quote id binds one immutable purpose, subject and price.
    fn binding(b: &Charge) -> Vec<u8> {
        let mut v = b.champion.to_vec();
        v.extend(b.budget);
        v.extend(b.op.to_be_bytes());
        v.extend(b.term.to_be_bytes());
        v.extend(b.revision.to_be_bytes());
        v.extend(b.subject);
        if b.op != HOLD {
            v.extend(b.amount.to_be_bytes());
        }
        v
    }

    struct Permit {
        asset: B32,
        left: u128,
        cap: u128,
        ru: u64,
        raw: Vec<u8>,
    }

    fn amount(x: &[u8]) -> Result<u128, Fail> {
        Ok(u128::from_be_bytes(x.try_into().map_err(|_| invariant())?))
    }
    fn word(x: &[u8]) -> Result<u64, Fail> {
        Ok(u64::from_be_bytes(x.try_into().map_err(|_| invariant())?))
    }

    pub(crate) fn remaining<V: StateView + ?Sized>(s: &V, bill: &Charge) -> Result<u128, Fail> {
        let row = read(s, &budget(&bill.budget))?.ok_or_else(denied)?;
        if row.len() != 80 {
            return Err(invariant());
        }
        if row[..32] != bill.champion {
            return Err(denied());
        }
        amount(&row[64..])
    }

    // Detached, opt-in projection of *already accepted* economics for a
    // single decision. No signer, parser, activation, or issuer is implied.
    // The fixture models an independent source. Never build Accepted from a
    // proposed operation. An unsigned envelope cannot supply these fields.
    #[derive(Clone, Copy)]
    pub(crate) struct Accepted {
        pub main: Charge,
        pub hold: Option<Charge>,
        pub currency: B32,
        pub from: u64,
        pub until: u64,
        pub approved: u128,
        pub allowance: u128,
        pub close_ru: u64,
    }

    // Called on a disposable approval overlay. Exactly one initial allocation
    // and at most one later hold, no refill or implicit repeat authority.
    pub(crate) fn project(s: &mut dyn StateWrite, p: &Params, now: u64, proof: Option<&Accepted>) -> Result<(), Fail> {
        let a = proof.ok_or_else(denied)?;
        let b = &a.main;
        if !matches!(p.rules.joint_version(), 19 | 20)
            || !p.rules.joint_19()
            || !matches!(b.op, ACT | SET)
            || a.currency != p.rules.currency_asset
            || now < a.from
            || now >= a.until
            || a.approved == 0
            || read(s, &budget(&b.budget))?.is_some()
            || (a.close_ru > 0) != a.hold.is_some()
            || (a.close_ru > 0 && (b.op != ACT || !(5_000..=p.rules.system_work_ru()).contains(&a.close_ru)))
            || (b.op == SET && a.allowance != 0)
        {
            return Err(denied());
        }
        let mut total = b.amount.checked_add(a.allowance).ok_or_else(denied)?;
        if let Some(h) = &a.hold {
            if h.op != HOLD
                || h.champion != b.champion
                || h.subject != b.subject
                || h.budget != b.budget
                || h.term != b.term
                || h.revision != b.revision
                || h.amount == 0
                || h.quote == b.quote
                || h.quote == ZERO32
                || read(s, &quote(&h.quote))?.is_some()
            {
                return Err(denied());
            }
            total = total.checked_add(h.amount).ok_or_else(denied)?;
        }
        if total > a.approved {
            return Err(denied());
        }
        seed(s, b, a.approved, a.from..a.until, a.allowance, a.close_ru, p)?;
        if let Some(h) = &a.hold {
            seed(s, h, a.approved, a.from..a.until, 0, 0, p)?;
        }
        Ok(())
    }

    // Isolated comparison, no selector. The accepted record and physical
    // measurements are separate inputs. Only the fixture can supply the
    // former. Do not use an object supplied by a transaction as acceptance.
    // A release will need an independently authenticated issuer and replay.
    #[derive(Clone, Copy)]
    struct MeteredApproval {
        network: B32,
        version: u32,
        rates: (u128, u128),
        grant: Accepted,
        bytes: u64,
        work: u64,
    }

    fn rate_card(p: &Params) -> Result<fees::FeeRules, Fail> {
        fees::FeeRules::new(
            p.rules
                .fee_resources
                .iter()
                .map(|(id, r)| {
                    (
                        *id,
                        chain_econ::fees::FeeResource {
                            kind: r.kind,
                            section_id: r.section_id,
                            target_per_slot: r.target_per_slot,
                            max_per_block: r.max_per_block,
                            min_base_fee: r.min_base_fee,
                            change_denominator: r.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .map_err(|_| denied())
    }

    fn once<F>(
        s: &mut chain_state::State,
        cx: &Cx<'_>,
        ticket: Option<&MeteredApproval>,
        b: &Charge,
        len: u64,
        apply: F,
    ) -> Result<fees::Charge, Fail>
    where
        F: FnOnce(&mut dyn StateWrite, &fees::FeeStep<'_>) -> Result<u64, Fail>,
    {
        let t = ticket.ok_or_else(denied)?;
        let p = cx.params;
        let g = &t.grant;
        let now = cx.block.time_ms;
        if t.network != p.rules.network_id
            || t.version != p.rules.version
            || cx.fee.is_some()
            || g.main != *b
            || len != t.bytes
            || len == 0
            || len > p.rules.max_tx_bytes as u64
            || t.work == 0
            || t.work > p.rules.max_tx_work
            || !matches!(b.op, ACT | SET)
            || g.currency != p.rules.currency_asset
            || now < g.from
            || now >= g.until
        {
            return Err(denied());
        }
        let auth = authorize(s, p, now, b)?;
        let n = auth.raw.len().checked_sub(41).ok_or_else(invariant)?;
        if auth.left != g.approved
            || auth.cap != g.allowance
            || auth.ru != g.close_ru
            || word(&auth.raw[n..n + 8])? != g.from
            || word(&auth.raw[n + 8..n + 16])? != g.until
        {
            return Err(denied());
        }
        match g.hold {
            Some(h)
                if g.close_ru > 0
                    && h.subject == b.subject
                    && h.champion == b.champion
                    && h.budget == b.budget
                    && h.term == b.term
                    && h.revision == b.revision
                    && hold_cap(s, cx, &h)? == h.amount => {}
            None if g.close_ru == 0 => (),
            _ => return Err(denied()),
        }
        let rates = rate_card(p)?;
        let table = fees::BlockFees {
            fee_rules: &rates,
            base_fees: fees::base_fees_of(s, &rates)?,
            ru_so_far: 0,
            proposer: (ZERO32, ZERO32),
        };
        if rates.txs_base_fees(&table.base_fees).map_err(|_| denied())? != t.rates {
            return Err(denied());
        }
        let later = u128::from(g.close_ru).checked_mul(ru_price(s, p)?).ok_or_else(denied)?;
        let cap = b.amount.checked_sub(later).ok_or_else(denied)?;
        let available = money::balance(s, HolderKind::Principal, &b.champion, &g.currency)?
            .checked_sub(later)
            .ok_or_else(denied)?;
        let step =
            fees::FeeStep::projected_champion(&table, &p.rules, fees::TxTerms::new(len, t.work, cap, 0), available)
                .ok_or_else(denied)?;
        let terms = step.terms().ok_or_else(invariant)?;
        if terms.reserve() != cap || !terms.due() {
            return Err(denied());
        }
        // No money is reserved before the grant, subject, currency, phase,
        // balance, exact amount, time and same-view rate checks above.
        let mut tx = chain_state::Overlay::new(&*s);
        money::debit(&mut tx, HolderKind::Principal, &b.champion, &g.currency, b.amount)?;
        take(&mut tx, b, auth, b.amount, 1)?;
        let observed = apply(&mut tx, &step)?;
        if observed != t.work {
            return Err(denied());
        }
        let native = terms.charge(observed, codes::OK).map_err(|_| denied())?;
        if native.refund != 0 || native.tip != 0 || native.base.checked_add(later) != Some(b.amount) {
            return Err(denied());
        }
        fees::pool_add(&mut tx, &g.currency, b.amount)?;
        s.apply(&tx.into_diff()).map_err(|_| invariant())?;
        Ok(native)
    }

    pub(crate) fn seed(
        s: &mut dyn StateWrite,
        b: &Charge,
        approved: u128,
        window: std::ops::Range<u64>,
        allowance: u128,
        close_ru: u64,
        params: &Params,
    ) -> Result<(), Fail> {
        let (from, until) = (window.start, window.end);
        if [b.champion, b.budget, b.quote, b.subject].contains(&ZERO32)
            || from >= until
            || b.amount == 0
            || !matches!(b.op, SET | ACT | HOLD)
            || (b.op != ACT && (allowance != 0 || close_ru != 0))
            || read(s, &quote(&b.quote))?.is_some()
        {
            return Err(denied());
        }
        if read(s, &budget(&b.budget))?.is_some() {
            // An additional quote may never reset available funds.
            if verified_left(s, b, params)? != approved {
                return Err(denied());
            }
        } else {
            let mut row = b.champion.to_vec();
            row.extend(params.rules.currency_asset);
            row.extend(approved.to_be_bytes());
            write(s, &budget(&b.budget), &row)?;
        }
        let mut raw = binding(b);
        raw.extend(params.rules.currency_asset);
        raw.extend(from.to_be_bytes());
        raw.extend(until.to_be_bytes());
        raw.extend((if b.op == HOLD { b.amount } else { allowance }).to_be_bytes());
        raw.extend(close_ru.to_be_bytes());
        raw.push(0);
        write(s, &quote(&b.quote), &raw)
    }

    fn verified_left(s: &dyn StateWrite, b: &Charge, p: &Params) -> Result<u128, Fail> {
        let row = read(s, &budget(&b.budget))?.ok_or_else(denied)?;
        if row.len() != 80 {
            return Err(invariant());
        }
        if row[..32] != b.champion || row[32..64] != p.rules.currency_asset {
            return Err(denied());
        }
        amount(&row[64..])
    }

    fn load(s: &dyn StateWrite, b: &Charge, p: &Params, now: u64, phase: u8) -> Result<Permit, Fail> {
        if !matches!(p.rules.joint_version(), 19 | 20) || !p.rules.joint_19() || b.amount == 0 {
            return Err(denied());
        }
        let raw = read(s, &quote(&b.quote))?.ok_or_else(denied)?;
        let mut key = binding(b);
        key.extend(p.rules.currency_asset);
        let n = key.len();
        if raw.len() < 106 {
            return Err(invariant());
        }
        if raw[..106] != key[..106] {
            return Err(denied());
        }
        if raw.len() != n + 41 || raw[n + 40] > 2 {
            return Err(invariant());
        }
        if raw[..n] != key[..] {
            return Err(denied());
        }
        let from = word(&raw[n..n + 8])?;
        let until = word(&raw[n + 8..n + 16])?;
        if from >= until {
            return Err(invariant());
        }
        if raw[n + 40] != phase {
            return Err(denied());
        }
        if now < from || now >= until {
            return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 0));
        }
        let ru = word(&raw[n + 32..n + 40])?;
        if ru != 0 && (!(5_000..=p.rules.system_work_ru()).contains(&ru) || b.op != ACT) {
            return Err(denied());
        }
        Ok(Permit {
            asset: p.rules.currency_asset,
            left: verified_left(s, b, p)?,
            cap: amount(&raw[n + 16..n + 32])?,
            ru,
            raw,
        })
    }

    // Admission permits only a paid, unused ACT with positive prepaid RU
    // onto the queue. The two rows are never deleted. Clock expiry, changed
    // rules, and funds left are checked independently at execution.
    pub(crate) fn require_prepaid(s: &dyn StateWrite, b: &Charge) -> Result<(), Fail> {
        if b.op != ACT || b.amount == 0 {
            return Err(invariant());
        }
        let q = read(s, &quote(&b.quote))?.ok_or_else(invariant)?;
        let row = read(s, &budget(&b.budget))?.ok_or_else(invariant)?;
        let id = binding(b);
        let n = id.len() + 32;
        if row.len() != 80
            || q.len() != n + 41
            || row[..32] != b.champion
            || q[..id.len()] != id[..]
            || q[id.len()..n] != row[32..64]
            || word(&q[n..n + 8])? >= word(&q[n + 8..n + 16])?
            || word(&q[n + 32..n + 40])? < 5000
            || q[n + 40] != 1
        {
            return Err(invariant());
        }
        Ok(())
    }

    fn take(s: &mut dyn StateWrite, b: &Charge, mut p: Permit, cost: u128, phase: u8) -> Result<(), Fail> {
        let next = p.left.checked_sub(cost).ok_or_else(|| Fail::field(codes::ALLOWANCE_INSUFFICIENT, 0))?;
        *p.raw.last_mut().ok_or_else(invariant)? = phase;
        let mut row = b.champion.to_vec();
        row.extend(p.asset);
        row.extend(next.to_be_bytes());
        write(s, &budget(&b.budget), &row)?;
        write(s, &quote(&b.quote), &p.raw)
    }

    use chain_state::keys::HolderKind;

    pub(crate) fn check_charge(s: &dyn StateWrite, cx: &Cx<'_>, b: &Charge) -> Result<(), Fail> {
        if !matches!(b.op, SET | ACT) || cx.fee.is_some() {
            return Err(denied());
        }
        authorize(s, cx.params, cx.block.time_ms, b).map(|_| ())
    }

    // At admission only. At wake, reprice the hold and verify the same
    // immutable ceiling again. Do not reserve a second automatic payment.
    pub(crate) fn hold_cap(s: &dyn StateWrite, cx: &Cx<'_>, b: &Charge) -> Result<u128, Fail> {
        if b.op != HOLD || cx.fee.is_some() {
            return Err(denied());
        }
        let a = load(s, b, cx.params, cx.block.time_ms, 0)?;
        if a.cap == 0 || a.cap != b.amount {
            return Err(denied());
        }
        Ok(a.cap)
    }

    fn authorize(s: &dyn StateWrite, p: &Params, now: u64, b: &Charge) -> Result<Permit, Fail> {
        let a = load(s, b, p, now, 0)?;
        if b.op == ACT
            && a.ru > 0
            && ru_price(s, p)?.checked_mul(u128::from(a.ru)).is_none_or(|required| b.amount < required)
        {
            return Err(denied());
        }
        if b.op == HOLD && (b.amount > a.cap || b.amount != hold_cost(s, p)?) {
            return Err(denied());
        }
        let cur = &p.rules.currency_asset;
        if money::balance(s, HolderKind::Principal, &b.champion, cur)? < b.amount {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0));
        }
        if b.amount > a.left {
            return Err(Fail::field(codes::ALLOWANCE_INSUFFICIENT, 0));
        }
        Ok(a)
    }

    pub(super) fn debit(s: &mut dyn StateWrite, p: &Params, now: u64, b: &Charge) -> Result<(), Fail> {
        let a = authorize(s, p, now, b)?;
        let cur = &p.rules.currency_asset;
        // Both rows exist. No allocation or treasury transfer here.
        // Subsequent storage faults must abort the caller's whole overlay.
        take(s, b, a, b.amount, 1)?;
        money::debit(s, HolderKind::Principal, &b.champion, cur, b.amount)?;
        fees::pool_add(s, cur, b.amount)?;
        Ok(())
    }

    pub(crate) fn close_ru(s: &dyn StateWrite, cx: &Cx<'_>, b: &Charge) -> Result<u64, Fail> {
        if b.op != ACT {
            return Err(denied());
        }
        Ok(load(s, b, cx.params, cx.block.time_ms, 0)?.ru)
    }

    fn current(s: &dyn StateWrite, env: &Env<'_>, b: &Charge, spend: u128) -> Result<Permit, Fail> {
        if b.op != ACT {
            return Err(denied());
        }
        let a = load(s, b, env.params, env.block.time_ms, 1)?;
        if spend > a.cap || spend > a.left {
            return Err(Fail::field(codes::ALLOWANCE_INSUFFICIENT, 0));
        }
        Ok(a)
    }

    pub(crate) fn check_current(s: &dyn StateWrite, env: &Env<'_>, b: &Charge, spend: u128) -> Result<(), Fail> {
        current(s, env, b, spend).map(|_| ())
    }

    // Called on the carried action's overlay. Consumes the allowance only.
    // The actual operation owns the payment and SpendWindow update.
    pub(crate) fn consume(s: &mut dyn StateWrite, env: &Env<'_>, b: &Charge, spend: u128) -> Result<(), Fail> {
        let a = current(s, env, b, spend)?;
        take(s, b, a, spend, 2)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{
            handlers::testkit::{cx, env, wallet, wallet_header, BLOCK},
            typed::{self, FeeShares},
        };
        use chain_state::{keys, Overlay, State};
        use chain_tx::rules::Rules;

        fn setup(op: u16, amount: u128) -> (State, Params, Charge) {
            let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
            for version in 1..=19 {
                r.version = version;
                r.define(chain_tx::versions::definition(version).unwrap());
                if let Some(values) = chain_tx::versions::entry_params(version) {
                    r.apply_params(&values).unwrap();
                }
            }
            assert!(r.joint_19());
            let p = Params::new(r);
            let b = Charge {
                champion: [1; 32],
                budget: [2; 32],
                quote: [3; 32],
                op,
                term: 0,
                revision: 1,
                subject: [4; 32],
                amount,
            };
            (State::new(), p, b)
        }

        fn fund(s: &mut dyn StateWrite, p: &Params, b: &Charge, qty: u128) {
            money::credit(s, HolderKind::Principal, &b.champion, &p.rules.currency_asset, qty).unwrap();
        }

        fn paid(s: &dyn StateWrite, p: &Params, b: &Charge, available: u128, left: u128, cost: u128) {
            let cur = &p.rules.currency_asset;
            assert_eq!(remaining(s, b).unwrap(), left);
            assert_eq!(money::balance(s, HolderKind::Principal, &b.champion, cur).unwrap(), available);
            assert_eq!(money::balance(s, HolderKind::System, &fees::fee_pool(), cur).unwrap(), cost);
            assert_eq!(typed::get::<FeeShares, _>(s, &keys::fee_shares()).unwrap().unassigned, cost);
        }

        #[test]
        fn projected_allowance_is_distinct_from_balance_and_decision() {
            let (mut s, p, b) = setup(SET, 7);
            let h = wallet_header();
            let signer = wallet();
            let c = cx(&h, &signer, &p);
            let now = BLOCK.time_ms;
            fund(&mut s, &p, &b, 100);
            let a = Accepted {
                main: b,
                hold: None,
                currency: p.rules.currency_asset,
                from: now,
                until: now + 1,
                approved: 7,
                allowance: 0,
                close_ru: 0,
            };
            let start = s.roots();
            assert!(project(&mut s, &p, now, None).is_err());
            assert!(check_charge(&s, &c, &b).is_err());
            for bad in [
                Accepted { currency: [0xdd; 32], ..a },
                Accepted { until: now, ..a },
                Accepted { from: now + 1, ..a },
                Accepted { approved: 6, ..a },
                Accepted { allowance: 1, ..a },
                Accepted { close_ru: 5000, ..a },
            ] {
                assert!(project(&mut s, &p, now, Some(&bad)).is_err());
                assert_eq!(start, s.roots());
            }
            project(&mut s, &p, now, Some(&a)).unwrap();
            assert_eq!(remaining(&s, &b).unwrap(), 7);
            let approved = s.roots();
            assert!(check_charge(&s, &c, &Charge { amount: 6, ..b }).is_err());
            check_charge(&s, &c, &b).unwrap();
            assert_eq!(approved, s.roots());
            charge(&mut s, &c, &b).unwrap();
            let once = s.roots();
            paid(&s, &p, &b, 93, 0, 7);
            assert!(project(&mut s, &p, now, Some(&a)).is_err());
            let other = Accepted { main: Charge { quote: [7; 32], ..b }, ..a };
            assert!(project(&mut s, &p, now, Some(&other)).is_err());
            assert!(check_charge(&s, &c, &b).is_err());
            assert_eq!(once, s.roots());
        }

        #[test]
        fn projected_pending_binds_two_distinct_quotes_and_only_debits_actual_hold() {
            let (mut s, p, base) = setup(ACT, 1);
            let h = wallet_header();
            let signer = wallet();
            let c = cx(&h, &signer, &p);
            let e = Env { params: &p, ..env() };
            let now = BLOCK.time_ms;
            let fee = ru_price(&s, &p).unwrap() * 200_000;
            let due = hold_cost(&s, &p).unwrap();
            let b = Charge { amount: fee, ..base };
            let ceiling = Charge { op: HOLD, quote: [0x44; 32], amount: due + 1, ..b };
            let actual = Charge { amount: due, ..ceiling };
            let total = fee + due + 11;
            let a = Accepted {
                main: b,
                hold: Some(ceiling),
                currency: p.rules.currency_asset,
                from: now,
                until: now + 1,
                approved: total,
                allowance: 10,
                close_ru: 200_000,
            };
            fund(&mut s, &p, &b, total);
            let start = s.roots();
            for bad in [
                Accepted { hold: None, ..a },
                Accepted { hold: Some(Charge { subject: [7; 32], ..ceiling }), ..a },
                Accepted { hold: Some(Charge { quote: b.quote, ..ceiling }), ..a },
                Accepted { approved: total - 1, ..a },
                Accepted { allowance: u128::MAX, ..a },
            ] {
                assert!(project(&mut s, &p, now, Some(&bad)).is_err());
                assert_eq!(start, s.roots());
            }
            project(&mut s, &p, now, Some(&a)).unwrap();
            let approved = s.roots();
            assert!(hold_cap(&s, &c, &actual).is_err());
            assert_eq!(hold_cap(&s, &c, &ceiling).unwrap(), due + 1);
            assert_eq!(close_ru(&s, &c, &b).unwrap(), 200_000);
            check_charge(&s, &c, &b).unwrap();
            assert_eq!(s.roots(), approved);
            charge(&mut s, &c, &b).unwrap();
            paid(&s, &p, &b, due + 11, due + 11, fee);
            require_prepaid(&s, &b).unwrap();
            let queued = s.roots();
            {
                let mut scratch = Overlay::new(&s);
                hold(&mut scratch, &e, &actual).unwrap();
                paid(&scratch, &p, &b, 11, 11, fee + due);
            }
            assert_eq!(s.roots(), queued);
            hold(&mut s, &e, &actual).unwrap();
            paid(&s, &p, &b, 11, 11, fee + due);
            assert!(hold(&mut s, &e, &actual).is_err());
            consume(&mut s, &e, &b, 10).unwrap();
            paid(&s, &p, &b, 11, 1, fee + due);
        }

        #[test]
        fn fee_step_reserves_exactly_once_and_rolls_back_on_mismatch() {
            for (op, later) in [(SET, 0u64), (ACT, 0), (ACT, 200_000)] {
                let (mut s, p, base) = setup(op, 1);
                let h = wallet_header();
                let signer = wallet();
                let c = cx(&h, &signer, &p);
                let now = BLOCK.time_ms;
                let rates = rate_card(&p).unwrap();
                let charged = fees::base_fees_of(&s, &rates).unwrap();
                let (bytes, ru) = rates.txs_base_fees(&charged).unwrap();
                // Synthetic dimensions, not an adopted service tariff.
                let len = 512u64;
                let work = 500_000u64;
                let amount = u128::from(len) * bytes + u128::from(work + later) * ru;
                let b = Charge { amount, ..base };
                let hold = (later != 0).then_some(Charge { quote: [0x44; 32], op: HOLD, amount: 55_450 * ru, ..b });
                let approved = amount + hold.map_or(0, |x| x.amount);
                let g = Accepted {
                    main: b,
                    hold,
                    currency: p.rules.currency_asset,
                    from: now,
                    until: now + 1,
                    approved,
                    allowance: 0,
                    close_ru: later,
                };
                let ticket = MeteredApproval {
                    network: p.rules.network_id,
                    version: p.rules.version,
                    rates: (bytes, ru),
                    grant: g,
                    bytes: len,
                    work,
                };
                fund(&mut s, &p, &b, approved + 10);
                project(&mut s, &p, now, Some(&g)).unwrap();
                let prior = s.roots();
                let table =
                    fees::BlockFees { fee_rules: &rates, base_fees: charged, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
                let ordinary = fees::FeeStep::new(&table, false, &p.rules);
                let occupied = Cx { fee: Some(&ordinary), ..c };
                assert!(check_charge(&s, &occupied, &b).is_err());
                assert!(charge(&mut s, &occupied, &b).is_err());
                for (context, proof, size) in
                    [(&occupied, Some(&ticket), len), (&c, None, len), (&c, Some(&ticket), len + 1)]
                {
                    assert!(once(&mut s, context, proof, &b, size, |_, _| panic!("unexpected execution")).is_err());
                }
                // A price can keep the same total despite a different schedule.
                for wrong in [
                    MeteredApproval {
                        rates: (bytes.saturating_sub(u128::from(work + later)), ru + u128::from(len)),
                        ..ticket
                    },
                    MeteredApproval { version: 18, ..ticket },
                    MeteredApproval { network: [0x7a; 32], ..ticket },
                    MeteredApproval { grant: Accepted { main: Charge { amount: b.amount - 1, ..b }, ..g }, ..ticket },
                ] {
                    assert!(once(&mut s, &c, Some(&wrong), &b, len, |_, _| panic!("grant drift")).is_err());
                }
                for bad in [work - 1, work + 1] {
                    let wrong = MeteredApproval { work: bad, ..ticket };
                    assert!(once(&mut s, &c, Some(&wrong), &b, len, |_, _| panic!("unexpected reservation")).is_err());
                    assert!(once(&mut s, &c, Some(&ticket), &b, len, |_, _| Ok(bad)).is_err());
                }
                assert!(once(&mut s, &c, Some(&ticket), &b, len, |state, _| {
                    money::credit(state, HolderKind::Principal, &[0xdd; 32], &g.currency, 1)?;
                    Err(denied())
                })
                .is_err());
                assert_eq!(prior, s.roots());
                let result = once(&mut s, &c, Some(&ticket), &b, len, |state, step| {
                    assert_eq!(step.terms().unwrap().reserve(), amount - u128::from(later) * ru);
                    assert_eq!(
                        money::balance(state, HolderKind::Principal, &b.champion, &g.currency)?,
                        approved + 10 - amount
                    );
                    assert_eq!(remaining(state, &b)?, approved - amount);
                    assert_eq!(money::balance(state, HolderKind::System, &fees::fee_pool(), &g.currency)?, 0);
                    let duplicate = Cx { fee: Some(step), ..c };
                    assert!(charge(state, &duplicate, &b).is_err());
                    Ok(work)
                })
                .unwrap();
                assert_eq!(result.charge, amount - u128::from(later) * ru);
                assert_eq!(result.tip, 0);
                paid(&s, &p, &b, approved + 10 - amount, approved - amount, amount);
                let done = s.roots();
                assert!(once(&mut s, &c, Some(&ticket), &b, len, |_, _| panic!("repeated")).is_err());
                assert_eq!(done, s.roots());
            }
        }

        #[test]
        fn approved_committee_once_and_atomic() {
            let (mut s, p, b) = setup(SET, 7);
            let now = BLOCK.time_ms;
            let h = wallet_header();
            let signer = wallet();
            let c = cx(&h, &signer, &p);
            fund(&mut s, &p, &b, 10);
            let start = s.roots();
            assert!(matches!(charge(&mut s, &c, &b), Err(Fail::Rule(_))));
            assert_eq!(start, s.roots());
            seed(&mut s, &b, 7, now..now + 1, 0, 0, &p).unwrap();
            let prior = s.roots();
            // Even a smaller charge is not the approved decision. Test
            // identity of the quote independently of affordable balance.
            assert!(matches!(charge(&mut s, &c, &Charge { amount: 6, ..b }), Err(Fail::Rule(_))));
            assert_eq!(prior, s.roots());
            for bad in [
                Charge { amount: 8, ..b },
                Charge { term: 1, ..b },
                Charge { revision: 2, ..b },
                Charge { subject: [9; 32], ..b },
                Charge { op: ACT, ..b },
                Charge { budget: [8; 32], ..b },
                Charge { quote: [8; 32], ..b },
                Charge { champion: [8; 32], ..b },
            ] {
                assert!(matches!(charge(&mut s, &c, &bad), Err(Fail::Rule(_))));
            }
            for t in [now - 1, now + 1] {
                assert!(matches!(debit(&mut s, &p, t, &b), Err(Fail::Rule(_))));
            }
            {
                let mut trial = Overlay::new(&s);
                charge(&mut trial, &c, &b).unwrap();
                paid(&trial, &p, &b, 3, 0, 7);
                // Caller discards its overlay on a later receipt failure.
            }
            assert_eq!(prior, s.roots());
            charge(&mut s, &c, &b).unwrap();
            let once = s.roots();
            assert!(matches!(charge(&mut s, &c, &b), Err(Fail::Rule(_))));
            assert_eq!(once, s.roots());
            paid(&s, &p, &b, 3, 0, 7);
        }

        #[test]
        fn prepaid_and_spend_have_distinct_effects() {
            let (mut s, p, template) = setup(ACT, 5);
            let fee = 6000 * ru_price(&s, &p).unwrap();
            let b = Charge { amount: fee, ..template };
            let e = Env { params: &p, ..env() };
            let now = e.block.time_ms;
            let h = wallet_header();
            let signer = wallet();
            let c = cx(&h, &signer, &p);
            fund(&mut s, &p, &b, fee + 25);
            seed(&mut s, &b, fee + 12, now..now + 1, 10, 6000, &p).unwrap();
            assert_eq!(close_ru(&s, &c, &b).unwrap(), 6000);
            assert!(check_current(&s, &e, &b, 1).is_err());
            charge(&mut s, &c, &b).unwrap();
            paid(&s, &p, &b, 25, 12, fee);
            let prepaid = s.roots();
            // Admission sees an ordinary refusal for an absent quote.
            // A previously admitted queue row cannot silently lose it.
            for key in [quote(&b.quote), budget(&b.budget)] {
                let mut trial = Overlay::new(&s);
                trial.delete(&key).unwrap();
                assert!(matches!(require_prepaid(&trial, &b), Err(Fail::Stop(_))));
                assert!(matches!(charge(&mut trial, &c, &b), Err(Fail::Rule(_))));
            }
            assert_eq!(prepaid, s.roots());
            // Expiry is not deletion. Provenance still exists and the
            // current eligibility check can deny the action normally.
            require_prepaid(&s, &b).unwrap();
            let mut expired = Env { params: &p, ..env() };
            expired.block.time_ms = now + 1;
            assert!(matches!(consume(&mut s, &expired, &b, 10), Err(Fail::Rule(_))));
            assert_eq!(prepaid, s.roots());
            assert!(consume(&mut s, &e, &b, 11).is_err());
            assert!(charge(&mut s, &c, &b).is_err());
            {
                let mut trial = Overlay::new(&s);
                consume(&mut trial, &e, &b, 10).unwrap();
                paid(&trial, &p, &b, 25, 2, fee);
            }
            assert_eq!(prepaid, s.roots());
            check_current(&s, &e, &b, 10).unwrap();
            consume(&mut s, &e, &b, 10).unwrap();
            let spent = s.roots();
            assert!(consume(&mut s, &e, &b, 0).is_err());
            assert_eq!(spent, s.roots());
            paid(&s, &p, &b, 25, 2, fee);
        }

        #[test]
        fn hold_current_floor_cap_funds_and_duplicate() {
            let (mut s, p, template) = setup(HOLD, 1);
            let e = Env { params: &p, ..env() };
            let qty = hold_cost(&s, &p).unwrap();
            let b = Charge { amount: qty, ..template };
            let now = e.block.time_ms;
            seed(&mut s, &b, qty, now..now + 1, 0, 0, &p).unwrap();
            let unfunded = s.roots();
            assert!(matches!(hold(&mut s, &e, &b), Err(Fail::Rule(_))));
            assert_eq!(unfunded, s.roots());
            fund(&mut s, &p, &b, qty);
            let ready = s.roots();
            for amount in [qty - 1, qty + 1] {
                assert!(matches!(hold(&mut s, &e, &Charge { amount, ..b }), Err(Fail::Rule(_))));
            }
            assert_eq!(ready, s.roots());
            hold(&mut s, &e, &b).unwrap();
            let once = s.roots();
            assert!(hold(&mut s, &e, &b).is_err());
            assert_eq!(once, s.roots());
            paid(&s, &p, &b, 0, 0, qty);
        }

        #[test]
        fn exhausted_budget_cannot_use_available_balance_or_other_budget() {
            let (mut s, p, b) = setup(SET, 8);
            let now = BLOCK.time_ms;
            fund(&mut s, &p, &b, 100);
            seed(&mut s, &b, 7, now..now + 1, 0, 0, &p).unwrap();
            let other = Charge { budget: [8; 32], quote: [9; 32], ..b };
            seed(&mut s, &other, 99, now..now + 1, 0, 0, &p).unwrap();
            let prior = s.roots();
            assert!(debit(&mut s, &p, now, &b).is_err());
            assert!(debit(&mut s, &p, now, &Charge { budget: other.budget, ..b }).is_err());
            assert_eq!(prior, s.roots());
            assert_eq!(remaining(&s, &other).unwrap(), 99);
        }
    }
}
