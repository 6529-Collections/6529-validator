//! Holding lots in transit to a mirror or awaiting their owner's return.
//! Holdings and counts use the same ordering and merge rules as the market.
use super::{add, sub, Abroad, Basis, ExecError, Fixed, BAD};
use crate::handlers::nft::lots::{self as shared, MAX_LOTS};
use crate::typed::{Holding, Lot};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Lots(Vec<Lot>);

impl Fixed for Lots {
    fn encode(&self, to: &mut Vec<u8>) {
        (self.0.len() as u16).encode(to);
        self.write_body(to);
    }
    fn decode(src: &mut &[u8]) -> Result<Self, ExecError> {
        let n = usize::from(u16::decode(src)?);
        Self::read_body(src, n)
    }
}
impl Lots {
    pub(super) fn write_counted(&self, to: &mut Vec<u8>) {
        (self.0.len() as u32).encode(to);
        self.write_body(to);
    }
    pub(super) fn read_counted(src: &mut &[u8]) -> Result<Self, ExecError> {
        let n = u32::decode(src)? as usize;
        Self::read_body(src, n)
    }
    fn write_body(&self, to: &mut Vec<u8>) {
        for x in &self.0 {
            x.quantity.encode(to);
            x.high.encode(to);
        }
    }
    fn read_body(src: &mut &[u8], n: usize) -> Result<Self, ExecError> {
        if n > MAX_LOTS {
            return Err(BAD);
        }
        let mut lots = Self::default();
        for _ in 0..n {
            let quantity = u64::decode(src)?;
            let high = u128::decode(src)?;
            if quantity == 0 || lots.0.last().is_some_and(|x| x.high <= high) {
                return Err(BAD);
            }
            lots.0.push(Lot { quantity, high });
        }
        lots.total()?;
        Ok(lots)
    }
    pub(super) fn total(&self) -> Result<u64, ExecError> {
        shared::total(&self.0)
    }
    fn push(&mut self, quantity: u64, high: u128) {
        if quantity > 0 {
            self.0.push(Lot { quantity, high });
        }
    }
    pub(super) fn merge(&mut self, incoming: Self) -> Result<(), ExecError> {
        shared::merge(&mut self.0, incoming.0)
    }
    pub(super) fn export(h: &mut Holding, q: u64) -> Result<Self, ExecError> {
        shared::take(h, q, false).map(Self)
    }
    pub(super) fn acquire(self, h: &mut Holding, q: u64, basis: u128) -> Result<(), ExecError> {
        shared::acquire(h, self.0, q, basis)
    }
    pub(super) fn home(&mut self, a: &mut Abroad, q: u64, own: u64, on_high: bool) -> Result<Self, ExecError> {
        let covered = own.min(self.total()?);
        let mut ret = Self(shared::split(&mut self.0, covered, true)?);
        // A term change cannot leave spent highs behind in the count.
        if !on_high {
            return Ok(Self::default());
        }
        a.on_high()?;
        let plain = (own - covered).min(a.plain_qty);
        a.plain_qty -= plain;
        ret.push(plain, a.plain_high);
        ret.push(sub(q, covered + plain)?, 0);
        Ok(ret)
    }
}

impl Abroad {
    pub(super) fn on_high(&mut self) -> Result<(), ExecError> {
        if self.on_base == 0 {
            self.plain_qty = self.minted;
            self.plain_high = if self.minted == 0 { 0 } else { self.basis.average(self.minted)?.0 };
            self.on_base = 1;
        }
        Ok(())
    }
    pub(super) fn add_plain(&mut self, q: u64, basis: &Basis) -> Result<(), ExecError> {
        let sum = Basis::product(self.plain_high, self.plain_qty).plus(basis)?;
        self.plain_qty = add(self.plain_qty, q)?;
        self.plain_high = sum.average(self.plain_qty)?.0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lot(quantity: u64, high: u128) -> Lot {
        Lot { quantity, high }
    }
    #[test]
    fn lowest_leaves_highest_returns_and_other_copies_start_at_zero() {
        let mut holder = Holding { quantity: 9, lots: vec![lot(3, 12), lot(2, 6), lot(4, 1)], ..Default::default() };
        let mut exported = Lots::export(&mut holder, 5).unwrap();
        assert_eq!(holder.lots, vec![lot(3, 12), lot(1, 6)]);
        assert_eq!(exported.0, vec![lot(1, 6), lot(4, 1)]);
        let mut a = Abroad::default();
        let first = exported.home(&mut a, 2, 2, true).unwrap();
        assert_eq!(first.0, vec![lot(1, 6), lot(1, 1)]);
        let second = exported.home(&mut a, 4, 3, true).unwrap();
        assert_eq!(second.0, vec![lot(3, 1), lot(1, 0)]);
        assert_eq!(exported.total().unwrap(), 0);
    }
    #[test]
    fn lowering_freezes_basis_and_older_mints_add_their_own_weight() {
        let mut a = Abroad { minted: 3, basis: Basis::product(40, 3), ..Default::default() };
        a.on_high().unwrap();
        a.add_plain(2, &Basis::product(30, 2)).unwrap();
        assert_eq!((a.plain_high, a.plain_qty), (36, 5));
        let lots = Lots::default().home(&mut a, 7, 6, true).unwrap();
        assert_eq!(lots.0, vec![lot(5, 36), lot(2, 0)]);
        a.on_high().unwrap();
        assert_eq!(a.plain_qty, 0);
    }
    #[test]
    fn off_base_return_consumes_highest_lots_even_when_none_are_credited() {
        let mut saved = Lots(vec![lot(2, 100), lot(4, 25)]);
        let mut a = Abroad::default();
        assert_eq!(saved.home(&mut a, 3, 3, false).unwrap(), Lots::default());
        assert_eq!(saved.0, vec![lot(3, 25)]);
        assert_eq!(a.on_base, 0);
        assert_eq!(saved.home(&mut a, 3, 3, true).unwrap().0, vec![lot(3, 25)]);
    }
    #[test]
    fn lower_pair_wins_ties_and_huge_products_do_not_wrap() {
        let mut x = Lots((1..=8).rev().map(|i| lot(1, i)).collect());
        x.merge(Lots(vec![lot(1, 0)])).unwrap();
        assert_eq!(x.0.len(), 8);
        assert_eq!(x.0.last(), Some(&lot(2, 0)));
        x.merge(Lots(vec![lot(2, 1u128 << 127)])).unwrap();
        assert_eq!(x.0[0], lot(2, 1u128 << 127));
        let mut buf = Vec::new();
        x.encode(&mut buf);
        assert_eq!(Lots::decode(&mut &buf[..]).unwrap(), x);
        assert!(Lots::decode(&mut &[0u8, 9][..]).is_err());
    }

    // Independent unbounded-integer oracle. Products exceed u128.
    #[test]
    fn wide_transit_combines_two_full_lists_at_minimum_loss() {
        let mut holding = Holding {
            quantity: 1_218_815_889_908_355,
            lots: vec![
                lot(153_408_818_266_572, 20_640_538_241_631_971_691_571_291_847),
                lot(221_938_305_860_238, 15_564_743_205_121_490_272_448_274_688),
                lot(87_694_076_496_114, 15_240_927_765_180_217_019_910_974_499),
                lot(154_784_382_675_303, 13_211_925_379_279_222_909_516_979_201),
                lot(119_494_623_481_620, 11_700_144_723_268_841_981_403_646_773),
                lot(111_548_876_951_468, 9_443_800_035_228_817_581_474_208_268),
                lot(121_189_654_348_081, 5_096_525_800_746_985_456_366_147_827),
                lot(248_757_151_828_959, 4_826_237_889_304_927_178_608_707_930),
            ],
            ..Default::default()
        };
        let transit = Lots::export(&mut holding, 1_065_593_184_621_849).unwrap();
        let mut count = Lots(vec![
            lot(135_078_291_311_706, 16_890_890_011_424_226_374_129_106_082),
            lot(16_492_666_942_524, 12_682_058_197_516_113_484_660_865_455),
            lot(235_754_936_794_636, 11_021_180_645_607_539_453_482_529_018),
            lot(153_175_309_908_543, 10_067_619_179_156_165_061_395_683_519),
            lot(193_646_226_899_238, 7_771_228_217_682_975_922_231_113_446),
            lot(199_755_000_227_454, 7_062_941_709_217_725_109_370_702_429),
            lot(240_327_593_986_653, 6_612_595_666_408_243_702_584_318_548),
            lot(11_950_585_556_610, 2_338_186_675_688_638_525_529_848_177),
        ]);
        count.merge(transit).unwrap();
        assert_eq!(
            count.0,
            vec![
                lot(444_896_786_648_124, 15_240_927_765_180_217_019_910_974_499),
                lot(154_784_382_675_303, 13_211_925_379_279_222_909_516_979_201),
                lot(371_742_227_218_780, 11_021_180_645_607_539_453_482_529_018),
                lot(264_724_186_860_011, 9_443_800_035_228_817_581_474_208_268),
                lot(193_646_226_899_238, 7_771_228_217_682_975_922_231_113_446),
                lot(440_082_594_214_107, 6_612_595_666_408_243_702_584_318_548),
                lot(369_946_806_177_040, 4_826_237_889_304_927_178_608_707_930),
                lot(11_950_585_556_610, 2_338_186_675_688_638_525_529_848_177)
            ]
        );
    }
}
