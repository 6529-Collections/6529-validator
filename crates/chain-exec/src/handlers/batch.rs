//! BATCH_TRANSFER (0x0909, P61 "Batch payments", rule version 18; the network
//! draft A, the draft rules): one wallet, principal zero,
//! pays 1 to 32 addresses in one transaction, all or nothing.
//!
//! Step 6 (chain-tx's `batch::check`) has held the body's shape: the
//! currency, 1 to 32 outputs strictly ascending by address, none to the
//! zero address or the sender, each at least 1, the sum at most 2.1e28.
//! The handler, in order:
//!
//! | # | Check or effect | On failure |
//! | ---: | --- | --- |
//! | 1 | The sender's `Balance[ADDRESS a]`, after the reservation, covers the sum | 0x1007, field 2 |
//! | 2 | Each output in list order, `work::batch_output` RU, credited as a BALANCE_TRANSFER from the address account (`money::credit_from_address`): at once, or held, `work::held_extra` more | The credit's code (0x2902), field 2 and the output's 1-based position |
//! | 3 | The sum leaves `Balance[ADDRESS a]` | - |
//!
//! A failure keeps none of the handler's writes (`tx::execute_with`): no
//! output is credited or held, and section 6 charges the failure fee.
//!
//! One path only: a rule set runs BATCH_TRANSFER over held transfers (the
//! table refuses a row that opens it without them), so a batch under a
//! rule set without them stops the block; the reference never opens it
//! without them (envelope.py accepted_ops).

use chain_state::keys::HolderKind;
use chain_state::state::StateWrite;
use chain_tx::batch::BatchTransfer;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::address_word;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::money;
use crate::signer::Signer;

pub fn batch(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &BatchTransfer) -> Result<(), Fail> {
    let a = match cx.signer {
        Signer::PreIdentity { address } => *address,
        _ => {
            return Err(Fail::Stop(ExecError::Invariant(
                "a BATCH_TRANSFER not at principal zero, which step 5 refuses",
            )))
        }
    };
    if !cx.params.held_transfers {
        return Err(Fail::Stop(ExecError::Invariant(
            "a BATCH_TRANSFER without held transfers, which the table refuses",
        )));
    }
    let cur = &cx.params.currency_asset;
    if o.asset_id != *cur {
        return Err(Fail::Stop(ExecError::Invariant("a batch of an asset step 6 refuses")));
    }
    let total = o.sum().ok_or(Fail::Stop(ExecError::Invariant("a batch sum step 6 refuses")))?;
    let from = address_word(&a);
    // 1.
    if money::balance(&*s, HolderKind::Address, &from, cur)? < total {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    // 2.
    let prices = cx.params.rules.prices();
    for (j, out) in o.outputs.iter().enumerate() {
        cx.meter.add(chain_tx::work::batch_output(prices))?;
        let at = |f: Fail| match f {
            Fail::Rule(r) => Fail::Rule(Reject::field(r.code, 2, j as u32 + 1)),
            stop => stop,
        };
        // A credit that would be held meters held transfers' 24,600 as it
        // goes: 7,400 before its bounds, 17,200 after 0x2902.
        money::credit_from_address(s, &a, &out.to, out.amount, cx.block, cx.params, cx.meter).map_err(at)?;
    }
    // 3.
    money::debit(s, HolderKind::Address, &from, cur, total)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::params::Params;
    use crate::typed::{self, PendingCount};
    use chain_state::keys;
    use chain_state::state::StateView;
    use chain_state::{records, Overlay, State};
    use chain_tx::batch::BatchOutput;
    use chain_tx::hash::ZERO32;
    use chain_tx::header::TxHeader;

    const ONE: u128 = 1_000_000_000_000_000_000;
    const PROVEN: [u8; 20] = [0xc0; 20];

    /// Batch payments over held transfers over rule version 7's rule set,
    /// by their `opened`, never a rule-version number.
    fn params() -> Params {
        Params::new(chain_tx::batch::opened(chain_tx::held_transfers::opened(
            chain_tx::rules::Rules::row7_preview([0; 32]),
            11,
        )))
    }

    fn world() -> State {
        let mut s = state();
        records::write(&mut s, &keys::receivable(&PROVEN), vec![]).unwrap();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &chain_tx::ids::asset_fake6529(), 10 * ONE)
            .unwrap();
        s
    }

    fn body(outs: &[([u8; 20], u128)]) -> BatchTransfer {
        BatchTransfer {
            asset_id: chain_tx::ids::asset_fake6529(),
            outputs: outs.iter().map(|&(to, amount)| BatchOutput { to, amount }).collect(),
        }
    }

    fn go(s: &mut Overlay<'_, State>, o: &BatchTransfer, p: &Params) -> Result<u64, Fail> {
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        batch(s, &Cx { meter: &m, ..cx(&h, &pre, p) }, o).map(|()| m.op_work())
    }

    fn bal<V: StateView>(v: &V, a: &[u8; 20]) -> u128 {
        money::balance(v, HolderKind::Address, &address_word(a), &chain_tx::ids::asset_fake6529()).unwrap()
    }

    #[test]
    fn each_output_is_credited_as_a_transfer_is() {
        // A proven address at once; one that never signed, held; one below
        // the minimum at once. 13,100 an output, 24,600 more for the held.
        let s = world();
        let mut o = Overlay::new(&s);
        let (fresh, small) = ([0xd1; 20], [0xd2; 20]);
        let b = body(&[(PROVEN, 2 * ONE), (fresh, 3 * ONE), (small, ONE / 2)]);
        assert_eq!(go(&mut o, &b, &params()), Ok(3 * 13_100 + 24_600));
        assert_eq!((bal(&o, &PROVEN), bal(&o, &fresh), bal(&o, &small)), (2 * ONE, 0, ONE / 2));
        let id = chain_tx::ids::pending_id(&address_word(&ADDR), 0);
        assert_eq!(money::balance(&o, HolderKind::Pending, &id, &chain_tx::ids::asset_fake6529()), Ok(3 * ONE));
        assert_eq!(bal(&o, &ADDR), 10 * ONE - 2 * ONE - 3 * ONE - ONE / 2);
    }

    #[test]
    fn the_balance_covers_the_sum_or_nothing_moves() {
        let s = world();
        let mut o = Overlay::new(&s);
        let b = body(&[(PROVEN, 5 * ONE), ([0xd3; 20], 5 * ONE + 1)]);
        assert_eq!(go(&mut o, &b, &params()), Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2)));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn an_output_over_a_bound_fails_with_its_position() {
        // maxPendingPerSender 2: the third held output is refused, 0x2902,
        // field 2, item 3; the handler's caller drops every write.
        let mut p = params();
        p.rules.max_pending_per_sender = 2;
        let s = world();
        let mut o = Overlay::new(&s);
        let b = body(&[([0xd4; 20], ONE), ([0xd5; 20], ONE), ([0xd6; 20], ONE)]);
        assert_eq!(go(&mut o, &b, &p), Err(Fail::Rule(Reject::field(codes::PENDING_LIMIT, 2, 3))));
        // Up to the failing output the work was metered; the state is the
        // overlay's caller's to drop (all or nothing, `tx::execute_with`).
        let c = typed::get::<PendingCount, _>(&o, &keys::pending_count(PendingCount::SENDER, &address_word(&ADDR)));
        assert_eq!(c.unwrap().open, 2, "written in the handler's overlay, which the caller drops");
    }

    #[test]
    fn a_session_key_or_a_principal_stops_the_block() {
        // Step 5 refuses each (0x020C or 0x010E); a handler that saw one would
        // stop the block.
        let s = world();
        let mut o = Overlay::new(&s);
        let p = params();
        let member = Signer::Member { address: ADDR };
        for (h, signer) in
            [(wallet_header(), wallet()), (session_header(), session(live_grant())), (wallet_header(), member)]
        {
            let r = batch(&mut o, &cx(&h, &signer, &p), &body(&[(PROVEN, ONE)]));
            assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))), "{signer:?}");
        }
        assert!(o.diff().is_empty());
    }

    #[test]
    fn without_held_transfers_a_batch_stops_the_block() {
        // One path only: the table never opens BATCH_TRANSFER without held
        // transfers, so a rule set that did stops the block, nothing written.
        let mut p = params();
        p.rules.held_transfers = false;
        let s = world();
        let mut o = Overlay::new(&s);
        let r = go(&mut o, &body(&[(PROVEN, ONE)]), &p);
        assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))));
    }
}
