//! The founder and Champion commit to this payment policy at creation.
//! The later charter reveal, a committee signature or a vote cannot install
//! a new policy by themselves. Direct payments use a different document.
use crate::error::Fail;
use chain_tx::{
    champions::DAY_MS,
    codes,
    hash::{keccak256_parts, B32, ZERO32},
};

const PAYMENT: u16 = 1;
const OWN_TDH: u8 = 1;
const DEFAULT_BPS: u16 = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub group: B32,
    pub version: u32,
    pub mode: u8,
    pub duration_ms: u64,
    pub quorum_bps: u16,
    pub exclude_shared: bool,
    pub exclude_champions: bool,
}

impl Terms {
    /// Defaults apply only when preparing the commitment. The accepted
    /// action must open for the precise duration and quorum committed here.
    pub(crate) fn registered(
        group: B32,
        version: u32,
        mode: u8,
        duration_ms: Option<u64>,
        quorum_bps: Option<u16>,
        exclude_shared: bool,
        exclude_champions: bool,
    ) -> Result<Self, Fail> {
        let terms = Self {
            group,
            version,
            mode,
            duration_ms: duration_ms.unwrap_or(DAY_MS),
            quorum_bps: quorum_bps.unwrap_or(DEFAULT_BPS),
            exclude_shared,
            exclude_champions,
        };
        terms.check()?;
        Ok(terms)
    }

    fn check(self) -> Result<(), Fail> {
        if self.group == ZERO32
            || self.version == 0
            || !matches!(self.mode, 1..=3)
            || self.duration_ms == 0
            || !(1..=10_000).contains(&self.quorum_bps)
        {
            return Err(Fail::field(codes::FIELD_RULE, 0));
        }
        Ok(())
    }

    /// Use the existing CHARTER document field. The creation signature
    /// fixes it before any vote. A group is identified by both ID and
    /// version, while membership and weight are evaluated at the close.
    pub(crate) fn document(
        &self,
        network: &B32,
        founder: &B32,
        asset: &B32,
        recipient: &B32,
        per_act: u128,
        per_day: u128,
    ) -> Result<B32, Fail> {
        self.check()?;
        if [*network, *founder, *asset, *recipient].contains(&ZERO32) || per_act == 0 || per_act > per_day {
            return Err(Fail::field(codes::FIELD_RULE, 0));
        }
        Ok(keccak256_parts(&[
            b"6529/champion/voted-payment-policy/v1",
            network,
            founder,
            asset,
            &PAYMENT.to_be_bytes(),
            &[self.mode, OWN_TDH],
            recipient,
            &per_act.to_be_bytes(),
            &per_day.to_be_bytes(),
            &self.group,
            &self.version.to_be_bytes(),
            &self.duration_ms.to_be_bytes(),
            &self.quorum_bps.to_be_bytes(),
            &[u8::from(self.exclude_shared), u8::from(self.exclude_champions)],
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::champion_governance::decisions::actions::direct_document;
    use chain_tx::hash::keccak256;

    fn standard() -> Terms {
        Terms::registered([5; 32], 4, 1, None, None, true, false).unwrap()
    }

    fn document(t: Terms) -> Result<B32, Fail> {
        t.document(&[1; 32], &[2; 32], &[3; 32], &[4; 32], 100, 300)
    }

    #[test]
    fn optional_vote_defaults_are_exact_and_the_wire_preimage_is_unambiguous() {
        let t = standard();
        assert_eq!((t.duration_ms, t.quorum_bps), (86_400_000, 500));
        let mut bytes = b"6529/champion/voted-payment-policy/v1".to_vec();
        for v in 1u8..=3 {
            bytes.extend([v; 32]);
        }
        bytes.extend([0, 1, 1, 1]);
        bytes.extend([4; 32]);
        bytes.extend(100u128.to_be_bytes());
        bytes.extend(300u128.to_be_bytes());
        bytes.extend([5; 32]);
        bytes.extend(4u32.to_be_bytes());
        bytes.extend(86_400_000u64.to_be_bytes());
        bytes.extend(500u16.to_be_bytes());
        bytes.extend([1, 0]);
        assert_eq!(document(t).unwrap(), keccak256(&bytes));
        let explicit = Terms::registered([5; 32], 4, 1, Some(DAY_MS), Some(500), true, false).unwrap();
        assert_eq!(explicit, t);
        assert_ne!(document(t).unwrap(), direct_document(&[1; 32], &[2; 32], &[3; 32], &[4; 32], 100, 300).unwrap());
    }

    #[test]
    fn every_frozen_term_changes_the_commitment() {
        let t = standard();
        let expected = document(t).unwrap();
        for alternate in [
            Terms { group: [6; 32], ..t },
            Terms { version: t.version + 1, ..t },
            Terms { mode: 2, ..t },
            Terms { mode: 3, ..t },
            Terms { duration_ms: DAY_MS - 1, ..t },
            Terms { quorum_bps: 499, ..t },
            Terms { exclude_shared: false, ..t },
            Terms { exclude_champions: true, ..t },
        ] {
            assert_ne!(document(alternate).unwrap(), expected);
        }
        for i in 0..6 {
            let mut words = [[1; 32], [2; 32], [3; 32], [4; 32]];
            if i < 4 {
                words[i][31] ^= 1;
            }
            let amount = 100 + u128::from(i == 4);
            let day = 300 + u128::from(i == 5);
            let [network, owner, asset, recipient] = words;
            assert_ne!(t.document(&network, &owner, &asset, &recipient, amount, day).unwrap(), expected);
        }
    }

    #[test]
    fn no_implicit_mode_group_or_zero_override() {
        let t = standard();
        for bad in [
            Terms { group: ZERO32, ..t },
            Terms { version: 0, ..t },
            Terms { mode: 0, ..t },
            Terms { mode: 4, ..t },
            Terms { duration_ms: 0, ..t },
            Terms { quorum_bps: 0, ..t },
            Terms { quorum_bps: 10_001, ..t },
        ] {
            assert!(document(bad).is_err());
        }
        assert!(Terms::registered(t.group, 1, 3, Some(0), None, true, true).is_err());
        assert!(Terms::registered(t.group, 1, 3, None, Some(0), true, true).is_err());
        for bps in [1, 10_000] {
            let explicit = Terms::registered(t.group, 1, 3, Some(1), Some(bps), true, true).unwrap();
            assert!(document(explicit).is_ok());
        }
    }
}
