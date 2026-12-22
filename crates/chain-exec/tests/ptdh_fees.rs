//! pTDH's fees (P65 section 1, P61 6.3): the four operations take their
//! payer from the general rule, `fees::payer_of`, with no case of their
//! own, the same as RATING_SET's for the same header. A grantor or a
//! grantee identity pays as any principal does; a wallet grantee signing
//! as itself, principal zero, pays from its own address balance, bound or
//! not. The handlers write no balance: pTDH moves TDH weight, never money.

use chain_exec::fees::{self, Payer};
use chain_exec::money;
use chain_state::keys::HolderKind;
use chain_state::State;
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::{Op, RatingSet};
use chain_tx::ptdh_ops::{GrantScope, PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};

const ONE: u128 = 1_000_000_000_000_000_000;
const P: B32 = [0x51; 32];
const WALLET: [u8; 20] = [0x52; 20];

fn admitted(h: TxHeader, op: Op) -> Admitted {
    let sig = SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
    let tx = SignedTx {
        network_id: [0; 32],
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![sig],
    };
    Admitted { tx, op, tx_id: [0x77; 32], size: 0 }
}

fn rating() -> RatingSet {
    RatingSet {
        matter: 1,
        target_kind: 1,
        target: [0x53; 32],
        category: [0x54; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    }
}

fn ops() -> [Op; 4] {
    [
        Op::PtdhGrant(Box::new(PtdhGrant {
            scope: GrantScope { flags: chain_tx::ptdh_ops::scope::NIC, ..GrantScope::default() },
            end_day: 0,
            grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
            amounts: vec![10],
        })),
        Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] }),
        Op::PtdhEndSet(PtdhEndSet { grant_id: [0x56; 32], end_day: 0 }),
        Op::PtdhRate(PtdhRate { rating: rating(), grant_id: [0x56; 32] }),
    ]
}

#[test]
fn ptdh_fees_take_the_general_payer() {
    let cur = asset_fake6529();
    let mut s = State::new();
    money::credit(&mut s, HolderKind::Principal, &P, &cur, 100 * ONE).unwrap();
    money::credit(&mut s, HolderKind::Address, &address_word(&WALLET), &cur, 3 * ONE).unwrap();
    let wallet = TxHeader { principal: P, key_type: 1, key_id: address_word(&WALLET), ..TxHeader::default() };
    let zero = TxHeader { principal: ZERO32, ..wallet.clone() };
    for h in [wallet, zero] {
        let general = fees::payer_of(&s, &admitted(h.clone(), Op::RatingSet(rating())), &cur).unwrap();
        for op in ops() {
            let code = op.code();
            assert_eq!(fees::payer_of(&s, &admitted(h.clone(), op), &cur).unwrap(), general, "0x{code:04X}");
        }
    }
    // As 6.3 has it today: the identity's balance, and the wallet's own at
    // principal zero.
    let grant = || ops()[0].clone();
    let wallet = TxHeader { principal: P, key_type: 1, key_id: address_word(&WALLET), ..TxHeader::default() };
    assert_eq!(fees::payer_of(&s, &admitted(wallet.clone(), grant()), &cur), Ok((Payer::Principal, 100 * ONE)));
    let revoke = || ops()[1].clone();
    let zero = TxHeader { principal: ZERO32, ..wallet };
    assert_eq!(fees::payer_of(&s, &admitted(zero, revoke()), &cur), Ok((Payer::AddressAccount, 3 * ONE)));
}
