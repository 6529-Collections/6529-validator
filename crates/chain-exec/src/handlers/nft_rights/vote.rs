//! An identity-bound item cannot secure a voting proxy.
use crate::error::Fail;
use chain_tx::nft_ops::binding;

const VOTE: u8 = 4;
const HOLDS: u8 = 3;

/// Use the binding in force at the grant. Existing holds still apply.
pub(super) fn admit(current: u8, right: u8, mode: u8) -> Result<(), Fail> {
    if current == binding::IDENTITY && right == VOTE && mode == HOLDS {
        return Err(Fail::field(0x348d, 10));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::NftClass;
    use chain_tx::nft_ops::numbering;

    #[test]
    fn only_a_held_vote_on_an_identity_bound_class_stops_here() {
        for numbering in [numbering::NONE, numbering::AT_MINT] {
            for binding in [binding::FREE, binding::IDENTITY, binding::CONSENTED] {
                let class = NftClass { numbering, binding, ..Default::default() };
                for right in 1..=5 {
                    for mode in [1, 3] {
                        let expected = match (binding, right, mode) {
                            (binding::IDENTITY, 4, 3) => Err(Fail::field(0x348d, 10)),
                            _ => Ok(()),
                        };
                        assert_eq!(admit(class.binding, right, mode), expected, "{numbering} {binding} {right} {mode}");
                    }
                }
            }
        }
    }
}
