//! A watcher signs for a payment, beneficiary, interval and report on this network.
use super::*;
use chain_tx::{envelope::domain_separator, sig::recover_secp256k1};

pub(super) fn digest(network: &B32, id: &B32, who: &B32, from: u32, to: u32, report: &B32) -> B32 {
    let inner=Abi::tagged("StandingAttest(bytes32 standingId,bytes32 principal,uint32 fromDay,uint32 toDay,bytes32 reportHash,uint8 verdict)")
        .bytes32(id).bytes32(who).uint(from.into()).uint(to.into()).bytes32(report).uint(1).hash();
    keccak256(&[&[0x19, 1][..], &domain_separator(network), &inner].concat())
}
pub(super) fn encoded(arg: &[u8], data: &[u8]) -> Exec<bool> {
    let k = *arg.get(45).ok_or(CORRUPT)? as usize;
    Ok(data.len() == 4 + k * 109
        && data[..4] == (k as u32).to_be_bytes()
        && data[4..].chunks_exact(109).all(|chunk| chunk[40..44] == 65u32.to_be_bytes()))
}
pub(super) struct Check<'a, 'b> {
    pub s: &'a dyn StateView,
    pub cx: &'a Cx<'b>,
    pub pay: &'a Pay,
    pub id: &'a B32,
    pub who: B32,
    pub first: u32,
}
impl Check<'_, '_> {
    fn qualifies(&self, arg: &[u8], w: &B32) -> Exec<bool> {
        let mut r = Cursor(arg);
        let kind = r.byte()?;
        let category = r.next()?;
        let minimum = r.u64()?;
        let count = r.u32()?;
        if !active(self.s, w)? {
            return Ok(false);
        }
        if kind != 1 && self.pay.settled(self.s, w, true)?.is_none() {
            return Ok(false);
        }
        Ok(match kind {
            1 => self.pay.watchers.binary_search(w).is_ok(),
            2 => {
                let ((sum, raters), _) = crate::bindings::merge::total(self.s, 1, w, 1, &category)?;
                sum >= minimum.into() && raters >= count.into()
            }
            3 => crate::ratings::cap::cap(self.s, self.cx.tdh, w)? >= minimum.into(),
            _ => return Err(CORRUPT),
        })
    }
    pub fn cover(&self, arg: &[u8], data: &[u8]) -> Exec<Option<u32>> {
        let k = *arg.get(45).ok_or(CORRUPT)? as usize;
        if data.len() != 4 + k * 109 {
            return Ok(None);
        }
        let mut r = Cursor(data);
        if r.u32()? as usize != k {
            return Ok(None);
        }
        let mut previous = ZERO32;
        let mut last = u32::MAX;
        for _ in 0..k {
            let from = r.u32()?;
            let to = r.u32()?;
            let report = r.next()?;
            if from > self.first || self.first > to || r.u32()? != 65 {
                return Ok(None);
            }
            let hash = digest(&self.cx.params.rules.network_id, self.id, &self.who, from, to, &report);
            let Ok(address) = recover_secp256k1(&hash, &r.next()?) else { return Ok(None) };
            let Some(w) = money::bound_to(self.s, &address)? else { return Ok(None) };
            if w <= previous || w == self.who || !self.qualifies(arg, &w)? {
                return Ok(None);
            }
            previous = w;
            last = last.min(to);
        }
        Ok(Some(last))
    }

    pub fn claim_bits(&self, mut bits: u16, entries: &[op::Entry<'_>]) -> Exec<(u16, u32)> {
        let mut last = u32::MAX;
        for (i, (kind, _, arg)) in self.pay.nodes.iter().enumerate() {
            if *kind != 39 || arg.get(46) != Some(&1) {
                continue;
            }
            let data = entries.iter().find(|x| x.1 as usize == i).map_or(&[][..], |v| v.2);
            if let Some(to) = self.cover(arg, data)? {
                last = last.min(to)
            } else {
                bits &= !(1 << i)
            }
        }
        Ok((bits, last))
    }
}
