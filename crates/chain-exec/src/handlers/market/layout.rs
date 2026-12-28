//! On the first chain each object uses its ObjectId or DerivedId kind
//! as the record family. The two secondary indexes have their own keys.
use super::*;

pub(super) fn catalogue(p: &Params) -> bool {
    price::catalogue::active(p)
}

// Sale and OpenSales already have catalogue codecs, 1722 and 1724.
#[derive(Clone, Copy)]
pub(super) enum Family {
    Auction = 0x11,
    SaleBid = 0x13,
    Sealed = 0x15,
    Deposit = 0x16,
    Basket = 0x17,
    Offer = 0x18,
    FillMinimum = 0x19,
    AuctionLots = 0x1a,
}

impl Family {
    fn id(self, p: &Params) -> [u8; 2] {
        if !catalogue(p) {
            return [0xe1, self as u8];
        }
        let family: u16 = match self {
            Self::Auction => 0x1721,
            Self::SaleBid => 0x1723,
            Self::Sealed => 0x1725,
            Self::Deposit => 0x1726,
            Self::Basket => 0x1727,
            Self::Offer => 0x1728,
            Self::FillMinimum => 0x1c19,
            Self::AuctionLots => 0x1c1a,
        };
        family.to_be_bytes()
    }

    pub(super) fn key(self, p: &Params, id: &B32) -> Vec<u8> {
        [&self.id(p)[..], id].concat()
    }

    pub(super) fn header(self, p: &Params) -> [u8; 4] {
        let [hi, lo] = self.id(p);
        [hi, lo, 0, 1]
    }
}
