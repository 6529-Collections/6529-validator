//! Stored orders on the selected narrow profile. All children share the
//! transaction meter, including attempts whose state journal is discarded.
use super::*;
use chain_state::records::AccessError;
use chain_tx::{market_orders as direct, schema::Value};

const BAD: ExecError = ExecError::Invariant("a direct order missed its admission checks");

fn bump(m: &mut MakerOrders, expected: u64) -> Result<(), Fail> {
    if m.counter != expected {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    m.counter = m.counter.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    Ok(())
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    let person = rules.direct_orders3();
    let address = match cx.signer {
        Signer::PreIdentity { address } if !person => address,
        Signer::Wallet { address } if person && cx.header.principal != ZERO32 => address,
        _ => return Err(unexpected(code)),
    };
    let wallet = holder_of(address);
    if cx.header.key_id != wallet || direct::check(code, body, cx.header, &cx.params.rules).is_err() {
        return Err(unexpected(code));
    }
    let a = body.as_struct().ok_or(BAD)?;
    if code == direct::CANCEL_ALL {
        // The record is indexed by a concrete maker address. Step 9
        // verifies the signing wallet's own binding. A different address
        // must resolve to this principal, including an alias only after
        // merge stage 5 (heirs::acts_for uses the Step 9 Principal).
        let maker = a[0].as_b32().ok_or(BAD)?;
        if maker != wallet {
            let denied = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1);
            if !person {
                return Err(denied());
            }
            let other = word_address(&maker).ok_or_else(denied)?;
            cx.meter.add(cx.params.prices().read())?;
            let owner = money::bound_to(&*s, &other)?.ok_or_else(denied)?;
            if !crate::heirs::acts_for(&*s, rules, &cx.header.principal, &owner)? {
                return Err(denied());
            }
        }
        let key = keys::maker_orders(&maker);
        let mut m = typed::get::<MakerOrders, _>(&*s, &key)?;
        bump(&mut m, a[1].as_uint().ok_or(BAD)? as u64)?;
        typed::put(s, &key, &m)?;
        return Ok(());
    }
    let best = a[0].as_uint() == Some(2);
    let mut left = a[2].as_uint().ok_or(BAD)?;
    let mut journal = chain_state::Overlay::new(&*s);
    let mut any = false;
    for (i, v) in a[1].as_list().ok_or(BAD)?.iter().enumerate() {
        let fill = v.as_struct().and_then(OrderFill::from_fields).ok_or(BAD)?;
        let child = ids::object_id(cx.tx_id, i as u32, direct::BATCH_FILL);
        let mut one = chain_state::Overlay::new(&journal);
        cx.meter.add(if person { price::FILL_HOLD } else { price::FILL })?;
        // The meter belongs to the parent, even for a discarded child.
        // 175000 is a draft admission figure, not an additional charge.
        match reserve_stored(&mut one, &Cx { tx_id: &child, ..*cx }, &fill, address, Some(left), 0) {
            Err(Fail::Rule(r)) if r.code != codes::WORK_EXHAUSTED => {
                if !best {
                    return Err(rule(r.code, 2, i as u32 + 1));
                }
            }
            Err(e) => return Err(e),
            Ok(Reservation::OverTotal) => {
                if !best {
                    return Err(Fail::field(codes::FILL_LIMIT, 3));
                }
            }
            Ok(Reservation::Held) => {
                left -= fill.limit;
                journal.absorb(one.into_diff());
                any = true;
            }
        }
    }
    if !any {
        return Err(rule(direct::BATCH_EMPTY, 0, 0));
    }
    for (key, v) in journal.into_diff() {
        match v {
            Some(bytes) => s.set(&key, bytes),
            None => s.delete(&key),
        }
        .map_err(AccessError::State)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancel_all_never_wraps_or_decrements_open() {
        let mut row = MakerOrders { open: 7, counter: u64::MAX - 1 };
        assert!(matches!(bump(&mut row, 0), Err(Fail::Rule(r)) if r.code == 0x1001));
        bump(&mut row, u64::MAX - 1).unwrap();
        assert!(matches!(bump(&mut row, u64::MAX), Err(Fail::Rule(r)) if r.code == 0x1008));
        assert_eq!((row.open, row.counter), (7, u64::MAX));
    }
}
