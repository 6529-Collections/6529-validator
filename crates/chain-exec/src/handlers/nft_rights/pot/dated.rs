//! Dated payments come from the class's declared feeder. The order
//! authenticates that account and names its run start. Hold the money when
//! the order runs and move the index only when the record date arrives.
use super::*;
use crate::handlers::beyond::fund;

const DATES: u16 = 0x1b47;
const ROWS: usize = 4;

#[derive(Default)]
struct Dates {
    rows: Vec<(u64, u128)>,
    folded: u32,
}

impl Dates {
    fn decode(bytes: &[u8]) -> Result<Self, u16> {
        let mut r = read(bytes, DATES)?;
        let count = r.u32()? as usize;
        if count > ROWS {
            return Err(1);
        }
        let mut rows = Vec::with_capacity(count);
        let mut previous = 0;
        for _ in 0..count {
            let date = r.u64()?;
            let amount = r.u128()?;
            if date <= previous || amount == 0 {
                return Err(1);
            }
            rows.push((date, amount));
            previous = date;
        }
        let folded = r.u32()?;
        r.finish()?;
        Ok(Self { rows, folded })
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = header(DATES);
        b.extend((self.rows.len() as u32).to_be_bytes());
        for (date, amount) in &self.rows {
            b.extend(date.to_be_bytes());
            b.extend(amount.to_be_bytes());
        }
        b.extend(self.folded.to_be_bytes());
        b
    }
    fn add(&mut self, date: u64, amount: u128) -> Result<(), Fail> {
        match self.rows.binary_search_by_key(&date, |x| x.0) {
            Ok(i) => self.rows[i].1 = self.rows[i].1.checked_add(amount).ok_or_else(corrupt)?,
            Err(i) if self.rows.len() < ROWS => self.rows.insert(i, (date, amount)),
            _ => return Err(corrupt().into()),
        }
        Ok(())
    }
    fn apply(&mut self, now: u64, n: u64, index: &mut u128, undist: &mut u128) -> Result<(), Fail> {
        let count = self.rows.partition_point(|(date, _)| *date <= now);
        for (_, amount) in self.rows.drain(..count) {
            (*index, *undist) = dated_payment(*index, *undist, n, amount)?;
            self.folded = self.folded.saturating_add(1);
        }
        Ok(())
    }
}

/// NF9 keeps the record, including its count of past folds. The switch
/// removes the unpaid rows without ever moving them into the index.
pub(super) fn retire(s: &mut dyn StateWrite, id: &B32) -> Result<bool, ExecError> {
    let k = key(DATES, id);
    let Some(bytes) = s.get(&k).map_err(AccessError::State)? else { return Ok(false) };
    let mut dates = Dates::decode(&bytes).map_err(|_| corrupt())?;
    if !dates.rows.is_empty() {
        dates.rows.clear();
        s.set(&k, dates.encode()).map_err(AccessError::State)?;
    }
    Ok(true)
}

/// A dated payment already belongs to this pot. Preserve it as carry when
/// there are no units, the amount is too small, or the index is full.
fn dated_payment(index: u128, undist: u128, n: u64, amount: u128) -> Result<(u128, u128), Fail> {
    match payment(index, undist, n, amount) {
        Ok(result) => Ok(result),
        Err(_) => Ok((index, undist.checked_add(amount).ok_or_else(corrupt)?)),
    }
}

pub fn mode(s: &dyn StateView, w: &B32, c: u8) -> Result<u8, Fail> {
    if get(s, &registered_key(w, c))?.is_none() {
        return Ok(0);
    }
    Ok(Pot::load(s, w, c)?.mode)
}

/// Run before the first change of ownership, eligible supply or settled
/// stakes, and before a claim or another payment reads the index.
pub fn fold(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, c: u8) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Ok(());
    }
    fold_at(s, Some(cx), cx.block.time_ms, w, c)
}

pub(in crate::handlers) fn prepay_return(s: &dyn StateView, cx: &Cx<'_>, w: &B32, c: u8) -> Result<(), Fail> {
    if chain_tx::actions::active(cx.params) && get(s, &key(DATES, &class_id(w, c)))?.is_some() {
        cx.meter.add(chain_tx::work::nft::DATED_RECEIPT_END)?;
    }
    Ok(())
}

/// A receipt can expire after its currency retires. Folding moves no
/// balance and cannot require an active currency or a signing wallet.
pub(in crate::handlers) fn fold_return(s: &mut dyn StateWrite, now: u64, w: &B32, c: u8) -> Result<(), Fail> {
    fold_at(s, None, now, w, c)
}

fn fold_at(s: &mut dyn StateWrite, cx: Option<&Cx<'_>>, now: u64, w: &B32, c: u8) -> Result<(), Fail> {
    let k = key(DATES, &class_id(w, c));
    let Some(b) = get(s, &k)? else { return Ok(()) };
    if let Some(cx) = cx {
        cx.meter.add(1_000)?;
    }
    let mut dates = Dates::decode(&b).map_err(|_| corrupt())?;
    let due = dates.rows.partition_point(|(date, _)| *date <= now);
    if due == 0 {
        return Ok(());
    }
    if let Some(cx) = cx {
        cx.meter.add(300 * due as u64)?;
    }
    let mut p = Pot::load(s, w, c)?;
    if p.mode != 3 || p.family != registered::OPEN {
        return Err(corrupt().into());
    }
    if let Some(cx) = cx {
        p.check_currency(cx)?;
    }
    let ck = keys::nft_class(w, c);
    let mut class: NftClass = typed::get(s, &ck)?;
    let n = units(s, cx, w, c, &class)?;
    dates.apply(now, n, &mut class.patron_index, &mut p.undist)?;
    typed::put(s, &ck, &class)?;
    save(s, &registered_key(w, c), Some(p.encode()))?;
    save(s, &k, Some(dates.encode()))
}

fn record_date(start: u64, notice: u64) -> Option<u64> {
    if notice == 0 {
        return Some(start);
    }
    let grid = notice.div_ceil(3);
    start.checked_add(notice)?.div_ceil(grid).checked_mul(grid)
}

#[allow(clippy::too_many_arguments)]
pub fn from_account(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    w: &B32,
    c: u8,
    asset: &B32,
    account_id: &B32,
    amount: u128,
    run_start: Option<u64>,
) -> Result<bool, Fail> {
    require(chain_tx::actions::active(cx.params), 0x0106, 0)?;
    if amount == 0 || mode(s, w, c)? == 0 {
        return Ok(false);
    }
    fold(s, cx, w, c)?;
    let mut p = Pot::load(s, w, c)?;
    p.check_currency(cx)?;
    if p.asset != *asset {
        return Ok(false);
    }
    let now = cx.block.time_ms;
    let due = if let Some(start) = run_start {
        require(p.mode == 3 && start <= now, 0x3898, 73)?;
        record_date(start, fund::notice(s, w, c)?).ok_or(Fail::field(0x3898, 74))?
    } else {
        now
    };
    let id = class_id(w, c);
    if due > now {
        let k = key(DATES, &id);
        let b = get(s, &k)?.ok_or_else(corrupt)?;
        let mut dates = Dates::decode(&b).map_err(|_| corrupt())?;
        dates.add(due, amount)?;
        save(s, &k, Some(dates.encode()))?;
    } else {
        let ck = keys::nft_class(w, c);
        let mut class: NftClass = typed::get(s, &ck)?;
        let n = units(s, Some(cx), w, c, &class)?;
        let (next, carry) = if run_start.is_some() {
            // A run reaching its own record date pays immediately. No row
            // was written, so the count of folded dates stays unchanged.
            dated_payment(class.patron_index, p.undist, n, amount)?
        } else {
            let Ok(paid) = payment(class.patron_index, p.undist, n, amount) else { return Ok(false) };
            paid
        };
        class.patron_index = next;
        p.undist = carry;
        typed::put(s, &ck, &class)?;
        save(s, &registered_key(w, c), Some(p.encode()))?;
    }
    money::debit(s, crate::held_money::KIND, account_id, asset, amount)?;
    money::credit(s, crate::held_money::KIND, &id, asset, amount)?;
    Ok(true)
}

/// A stake was earning from settlement, even while it was unclaimed.
/// Subtract a floor from the higher checkpoint for a weighted ceiling
/// without a 192-bit addition.
pub fn stake_checkpoint(prior: &Holding, q: u64, index: u128, at_settle: u128) -> Result<u128, Fail> {
    weighted(prior.quantity, prior.patron_checkpoint, q, index, at_settle)
}
fn weighted(held: u64, cp: u128, q: u64, index: u128, at_settle: u128) -> Result<u128, Fail> {
    let total = held.checked_add(q).ok_or_else(corrupt)?;
    if q == 0 || at_settle > index || cp > index {
        return Err(corrupt().into());
    }
    let lower = if cp > at_settle { q } else { held };
    let discount = mul_div(cp.abs_diff(at_settle), lower.into(), total.into()).ok_or_else(corrupt)?;
    Ok(cp.max(at_settle) - discount)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dated_rows_merge_and_mature_once() {
        let mut d = Dates::default();
        assert_eq!(record_date(1, 10), Some(12));
        assert_eq!(record_date(2, 10), Some(12));
        assert_eq!(record_date(3, 10), Some(16));
        assert_eq!(record_date(3, 0), Some(3));
        assert_eq!(record_date(u64::MAX - 1, 2), None);
        d.add(16, 8).unwrap();
        d.add(12, 6).unwrap();
        d.add(12, 4).unwrap();
        let mut d = Dates::decode(&d.encode()).unwrap();
        assert_eq!(d.rows, vec![(12, 10), (16, 8)]);
        let (mut i, mut u) = (0, 0);
        d.apply(11, 2, &mut i, &mut u).unwrap();
        assert_eq!((i, u, d.folded), (0, 0, 0));
        d.apply(12, 2, &mut i, &mut u).unwrap();
        assert_eq!((i, u, d.folded), (5 * SCALE, 0, 1));
        d.apply(16, 4, &mut i, &mut u).unwrap();
        d.apply(17, 4, &mut i, &mut u).unwrap();
        assert_eq!((i, u, d.folded), (7 * SCALE, 0, 2));
        assert!(d.rows.is_empty());
    }
    #[test]
    fn dated_carry_and_untaken_stakes() {
        let mut d = Dates { rows: vec![(12, 1), (16, 1), (20, 2)], folded: u32::MAX - 1 };
        let (mut i, mut u) = (0, 0);
        d.apply(12, 0, &mut i, &mut u).unwrap();
        d.apply(16, 3_000_000_000, &mut i, &mut u).unwrap();
        assert_eq!((i, u, d.folded), (0, 2, u32::MAX));
        d.apply(20, 2, &mut i, &mut u).unwrap();
        assert_eq!((i, u, d.folded), (2 * SCALE, 0, u32::MAX));
        i = u128::MAX;
        d.add(24, 1).unwrap();
        d.apply(24, 1, &mut i, &mut u).unwrap();
        assert_eq!((i, u), (u128::MAX, 1));
        assert_eq!(weighted(2, 5, 1, 8, 3).unwrap(), 5);
        assert_eq!(weighted(1, 3, 2, 8, 5).unwrap(), 5);
        assert_eq!(weighted(0, 0, 2, 8, 5).unwrap(), 5);
        assert!(weighted(0, 0, 2, 3, 5).is_err());
    }

    #[test]
    fn immediate_dated_steps_and_existing_rows_have_the_same_index_effect() {
        for (index, carry, units, amount) in
            [(0, 0, 0, 7), (0, 1, 3_000_000_000, 1), (u128::MAX, 9, 1, 1), (4 * SCALE, 2, 6, 11)]
        {
            let mut d = Dates { rows: vec![(10, amount)], folded: 5 };
            let (mut folded, mut remainder) = (index, carry);
            d.apply(10, units, &mut folded, &mut remainder).unwrap();
            assert_eq!(d.folded, 6);
            assert_eq!(dated_payment(index, carry, units, amount).unwrap(), (folded, remainder));
        }
        assert!(dated_payment(0, u128::MAX, 0, 1).is_err());
    }

    #[test]
    fn taking_a_stake_keeps_only_the_existing_fraction_of_the_index() {
        for held in 0..=7 {
            for q in 1..=7 {
                for cp in 0..=8 {
                    for start in 0..=8 {
                        let at = weighted(held, cp, q, 8, start).unwrap();
                        let previous = (8 - cp) * u128::from(held) + (8 - start) * u128::from(q);
                        let now = (8 - at) * u128::from(held + q);
                        assert!(now <= previous && previous - now < u128::from(held + q));
                    }
                }
            }
        }
    }
}
