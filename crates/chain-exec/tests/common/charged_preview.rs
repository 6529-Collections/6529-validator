//! Exercise the fee step on a funded fork. The original fixture keeps
//! its own balances and witness, including any exact payout assertions.
use chain_econ::fees::FeeResource;
use chain_exec::{
    fees::{self, BlockFees, FeeRules, FeeStep, Payer},
    money, tx, EntryOrdinal, Env, TxOutcome,
};
use chain_state::{keys::HolderKind, State};
use chain_tx::{hash::ZERO32, r19_bridge, sig::Native};

pub fn check(state: &State, env: &Env<'_>, bytes: &[u8]) {
    let rules = &env.params.rules;
    let cur = &rules.currency_asset;
    let mut funded = state.copy_full();
    use chain_tx::codes::{Reject, UNKNOWN_OP};
    use chain_tx::envelope::SignedTx;

    let header = SignedTx::decode_admitted(bytes, rules).unwrap();
    assert_eq!(header.encode().unwrap(), bytes);
    assert_eq!(SignedTx::decode(bytes), Err(Reject::new(UNKNOWN_OP)));
    assert!(SignedTx::decode_admitted(&bytes[..bytes.len() - 1], rules).is_err());
    let h = &header.header;
    let code = header.op_type;
    let (kind, holder) =
        if h.principal == ZERO32 { (HolderKind::Address, h.key_id) } else { (HolderKind::Principal, h.principal) };
    let balance = |s: &State| money::balance(s, kind, &holder, cur).unwrap();
    // The wallet fixture claims currency from its lock. The principal
    // fixture claims a separate asset and pays fees from its own currency.
    let claim_pays = code == r19_bridge::CLAIM && h.principal == ZERO32;
    if !claim_pays {
        money::credit(&mut funded, kind, &holder, cur, h.max_fee).unwrap();
    }
    let (a, signers) = tx::admit_signed_at(&funded, bytes, rules, &env.block, &Native).unwrap();
    let pricing = FeeRules::new(
        rules
            .fee_resources
            .iter()
            .map(|(id, r)| {
                (
                    *id,
                    FeeResource {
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
    .unwrap();
    let block_fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&funded, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let (byte_price, work_price) = pricing.txs_base_fees(&block_fees.base_fees).unwrap();
    let step = FeeStep::new(&block_fees, signers.fee_allowance, rules);
    let plain_env = Env { entry_ordinal: &EntryOrdinal::new(), ..*env };
    let paid_env = Env { entry_ordinal: &EntryOrdinal::new(), ..*env };
    let plain = tx::execute_signed(&funded, &plain_env, &a, &signers.cosigners).unwrap();
    let paid = tx::execute_charged(&funded, &paid_env, &a, &signers.cosigners, &step).unwrap();
    let TxOutcome::Executed(plain) = plain else { panic!("{code:04x} control {plain:?}") };
    let TxOutcome::Executed(paid) = paid else { panic!("{code:04x} charged {paid:?}") };
    assert_eq!((plain.code, paid.code), (0, 0), "{code:04x}");
    assert_eq!(h.tip_per_ru, 0);
    let terms = step.terms().unwrap();
    let charge = paid.fee.unwrap();
    let expected = byte_price * (bytes.len() as u128) + work_price * u128::from(paid.ru_used);
    assert!(expected > 0 && expected <= h.max_fee);
    assert_eq!(charge.charge, expected);
    assert_eq!(charge.charge + charge.refund, terms.reserve());
    if claim_pays {
        assert_eq!(terms.payer(), Payer::ClaimedTotal);
        assert_eq!(step.claim_reservation(), terms.reserve());
    } else if code == r19_bridge::CLAIM {
        assert_eq!(terms.payer(), Payer::Principal);
        assert_eq!(step.claim_reservation(), 0);
    }
    let mut control = funded.copy_full();
    control.apply(&plain.diff).unwrap();
    funded.apply(&paid.diff).unwrap();
    let pool = |s: &State| money::balance(s, HolderKind::System, &fees::fee_pool(), cur).unwrap();
    assert_eq!(pool(&funded), pool(&control) + expected, "{code:04x} pool");
    assert_eq!(balance(&funded) + expected, balance(&control), "{code:04x} debit");
}
