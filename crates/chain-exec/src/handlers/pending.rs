//! PENDING_CLAIM (0x0903, CHAIN-SPEC 1.10): an address takes the credits
//! held for it.
//!
//! Step 9 (`admit`, chain-tx's rules): principal zero only while the
//! claiming address is unbound (0x2101, header field 2), and each item
//! open, held for this address, and not yet expired at the block's time
//! (0x2903, field 1 and the item's 1-based position). A claim that fails
//! either is inadmissible. So the handler fails only with 0x1009, when its
//! state bytes pass `maxWork`.
//!
//! The handler (`money::claim`) proves the address, closes the items and
//! credits their total to its holder: its principal when bound, else
//! `Balance[ADDRESS a]`. opWork is 10,300 plus 6,000 per item, both from
//! the body.
//!
//! Under held transfers (P61 "Held transfers from addresses: rule version
//! 11") the claim is always principal zero, bound or not, so 0x2101 never
//! applies; its total goes to `Balance[ADDRESS a]`, never through a
//! binding; and its opWork is `work::held_claim_start` (27,300) plus
//! `work::held_claim_item` (23,200) per item, at row 6's table.
//!
//! Section 6 reserves the fee from the claimed total alone: step 9 makes
//! the claim inadmissible (0x0305) when that total doesn't cover
//! `reserve` (`fees::cover`), and the handler holds `reserve` back before
//! it credits the rest (`FeeStep::claim_reservation`); what the charge
//! leaves returns to the same holder (`fees::pay`).

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::approvals::KEY_TYPE_CONTRACT;
use chain_tx::hash::{word_address, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::PendingClaim;
use chain_tx::wallet_delegates::KEY_TYPE_DELEGATE;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::money;
use crate::signer::Signer;
use crate::typed::{self, Pending};

/// Step 9's checks of a claim at block time `now_ms`, after the signer and
/// the nonce, its items in the currency `cur`.
pub fn admit<V: StateView + ?Sized>(
    view: &V,
    h: &TxHeader,
    o: &PendingClaim,
    now_ms: u64,
    cur: &B32,
) -> Result<(), Fail> {
    check_signer(view, h)?;
    check_items(view, h, o, now_ms, cur)
}

/// The claiming wallet's address, keyId's: a key wallet's (key type 1, 5
/// or 6) or, from rule version 18 (proposed, `approvals`), a contract
/// wallet's (key type 3), whose entry 0 signs for keyId's address, as
/// step 8 and the signer resolution find it. Its claim is one of its own
/// operations at principal zero (`approvals::OWN_OPS`), and step 5 refuses
/// key type 3 below rule version 18 and while the gate is closed. From
/// rule version 19 (proposed, `wallet_delegates`) a delegate's (key type
/// 24) too, whose entry 0 signs for keyId's address. Step 5 refuses every
/// other signer.
fn claimer(h: &TxHeader) -> Result<[u8; 20], Fail> {
    word_address(&h.key_id)
        .filter(|_| matches!(h.key_type, 1 | KEY_TYPE_CONTRACT | KEY_TYPE_DELEGATE | 5 | 6))
        .ok_or(Fail::Stop(ExecError::Invariant("a PENDING_CLAIM by other than a wallet, which step 5 refuses")))
}

/// Step 9's signer resolution for a claim (CHAIN-SPEC 1.10): principal
/// zero on a bound address fails 0x2101, naming header field 2. 5.7's one
/// order puts it before the nonce.
pub fn check_signer<V: StateView + ?Sized>(view: &V, h: &TxHeader) -> Result<(), Fail> {
    let a = claimer(h)?;
    PendingClaim::check_principal(h, money::bound_to(view, &a)?.is_some())?;
    Ok(())
}

/// Step 9's claim items (CHAIN-SPEC 1.10), after the nonce: each item is
/// this address's and not expired (0x2903, field 1 and the item).
pub fn check_items<V: StateView + ?Sized>(
    view: &V,
    h: &TxHeader,
    o: &PendingClaim,
    now_ms: u64,
    cur: &B32,
) -> Result<(), Fail> {
    let a = claimer(h)?;
    // Each item, read before chain-tx's check; it stops at the first that
    // fails, so the reads past it are only reads. An item that holds
    // nothing in the currency is none to claim (0x2903): one made before
    // the switch holds $fake6529, which no rule pays (1.10, 3.6).
    let mut held = Vec::with_capacity(o.pending_ids.len());
    for id in &o.pending_ids {
        let k = keys::pending(id);
        let item = if records::exists(view, &k)? && money::balance(view, HolderKind::Pending, id, cur)? > 0 {
            let pen = typed::get::<Pending, _>(view, &k)?;
            Some((pen.recipient, pen.expires_ms))
        } else {
            None
        };
        held.push((*id, item));
    }
    o.check_items(&a, now_ms, |id| held.iter().find(|(i, _)| i == id).and_then(|(_, item)| *item)).map_err(Fail::Rule)
}

pub fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PendingClaim) -> Result<(), Fail> {
    let a = match cx.signer {
        Signer::PreIdentity { address } | Signer::Wallet { address } => *address,
        Signer::SessionKey { .. } | Signer::Member { .. } | Signer::EpochKey { .. } => {
            return Err(Fail::Stop(ExecError::Invariant("a PENDING_CLAIM by a session key or a shared account")))
        }
    };
    // 5.4: 6,000 RU per item, 23,200 under held transfers, each as the
    // item closes, in list order. Step 9 has checked every item, and the
    // admission bound covers the handler's worst state, so it can't run
    // out.
    let held = cx.params.held_transfers;
    let per_item =
        if held { chain_tx::work::held_claim_item(cx.params.rules.prices()) } else { crate::work::CLAIM_PER_ITEM };
    // Section 6's reservation of the claim's fee comes out of the claimed
    // total (6.3); `fees::pay` returns what the charge leaves.
    let reservation = cx.fee.map_or(0, |f| f.claim_reservation());
    let cur = &cx.params.currency_asset;
    // Held transfers credit the address, never an identity it is bound to.
    // From rule version 17 the claimant's proof writes only where no
    // Receivable is (founder-run champions).
    let from_17 = cx.params.rules.champions();
    let (_, back) =
        money::claim_each(s, &a, cur, &o.pending_ids, cx.block.height, reservation, !held, from_17, &mut || {
            cx.meter.add(per_item)
        })?;
    if let Some(f) = cx.fee {
        f.held_back(back);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::money::Credited;
    use crate::params::Params;
    use crate::typed::AddressBinding;
    use chain_state::keys::HolderKind;
    use chain_state::{Overlay, State};
    use chain_tx::codes::{self, Reject};
    use chain_tx::hash::{address_word, B32, ZERO32};
    use chain_tx::ops::Op;

    const FRESH: [u8; 20] = [0xd0; 20];
    const OTHER: [u8; 20] = [0xd1; 20];
    const ONE: u128 = 1_000_000_000_000_000_000;

    /// P has sent FRESH two credits and OTHER one.
    fn world() -> (State, Vec<B32>) {
        let mut s = state();
        let p = Params::with_later_ops();
        let mut ids = vec![];
        for (to, x) in [(FRESH, 2), (FRESH, 3), (OTHER, 4)] {
            money::credit(&mut s, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), x * ONE).unwrap();
            let mut o = Overlay::new(&s);
            let Credited::Pending(id) = money::credit_address(&mut o, &to, x * ONE, &P, &BLOCK, &p).unwrap() else {
                panic!("pends")
            };
            money::debit(&mut o, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), x * ONE).unwrap();
            let d = o.into_diff();
            s.apply(&d).unwrap();
            ids.push(id);
        }
        (s, ids)
    }

    fn header_of(a: &[u8; 20]) -> TxHeader {
        TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(a), ..TxHeader::default() }
    }

    fn item_refused(i: u32) -> Reject {
        Reject::field(codes::NOT_PENDING_RECIPIENT, 1, i)
    }

    fn sorted(mut ids: Vec<B32>) -> PendingClaim {
        ids.sort();
        PendingClaim { pending_ids: ids }
    }

    #[test]
    fn step_9_admits_only_open_items_of_this_address() {
        let (s, ids) = world();
        let h = header_of(&FRESH);
        let now = BLOCK.time_ms;
        assert_eq!(admit(&s, &h, &sorted(ids[..2].to_vec()), now, &chain_tx::ids::asset_fake6529()), Ok(()));
        // OTHER's item, at its position in the set.
        let mixed = sorted(vec![ids[0], ids[2]]);
        let at = mixed.pending_ids.iter().position(|i| *i == ids[2]).unwrap() as u32 + 1;
        assert_eq!(admit(&s, &h, &mixed, now, &chain_tx::ids::asset_fake6529()), Err(Fail::Rule(item_refused(at))));
        // An item that doesn't exist.
        assert_eq!(
            admit(&s, &h, &sorted(vec![[9; 32]]), now, &chain_tx::ids::asset_fake6529()),
            Err(Fail::Rule(item_refused(1)))
        );
        // At its expiry it can no longer be claimed; a millisecond before,
        // it can.
        let expires = now + Params::with_later_ops().pending_expiry_ms;
        assert_eq!(admit(&s, &h, &sorted(vec![ids[0]]), expires - 1, &chain_tx::ids::asset_fake6529()), Ok(()));
        assert_eq!(
            admit(&s, &h, &sorted(vec![ids[0]]), expires, &chain_tx::ids::asset_fake6529()),
            Err(Fail::Rule(item_refused(1)))
        );
    }

    /// Rule version 18 (proposed): a contract wallet's claim, entry 0 of
    /// keyType 3, claims for keyId's address as a key wallet's does, its
    /// items read for that address. Below rule version 18 step 5 refuses
    /// key type 3 first.
    #[test]
    fn a_contract_wallet_claims_for_its_address() {
        let (s, ids) = world();
        let h = TxHeader { key_type: KEY_TYPE_CONTRACT, ..header_of(&FRESH) };
        let cur = chain_tx::ids::asset_fake6529();
        assert_eq!(admit(&s, &h, &sorted(ids[..2].to_vec()), BLOCK.time_ms, &cur), Ok(()));
        assert_eq!(admit(&s, &h, &sorted(vec![ids[2]]), BLOCK.time_ms, &cur), Err(Fail::Rule(item_refused(1))));
    }

    #[test]
    fn principal_zero_on_a_bound_address_is_refused() {
        let (mut s, ids) = world();
        let b = AddressBinding { principal_id: P, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&FRESH), &b).unwrap();
        let claim = sorted(vec![ids[0]]);
        let r = admit(&s, &header_of(&FRESH), &claim, BLOCK.time_ms, &chain_tx::ids::asset_fake6529());
        assert_eq!(r, Err(Fail::Rule(Reject::header(codes::ADDRESS_BOUND, 2))));
        // With the principal it is bound to, it is admitted.
        let h = TxHeader { principal: P, ..header_of(&FRESH) };
        assert_eq!(admit(&s, &h, &claim, BLOCK.time_ms, &chain_tx::ids::asset_fake6529()), Ok(()));
    }

    #[test]
    fn the_handler_moves_the_total_to_the_address() {
        let (s, ids) = world();
        let mut o = Overlay::new(&s);
        let (h, pre, p) = (header_of(&FRESH), Signer::PreIdentity { address: FRESH }, Params::with_later_ops());
        claim(&mut o, &cx(&h, &pre, &p), &sorted(ids[..2].to_vec())).unwrap();
        assert_eq!(
            money::balance(&o, HolderKind::Address, &address_word(&FRESH), &chain_tx::ids::asset_fake6529()),
            Ok(5 * ONE)
        );
        assert_eq!(money::proven(&o, &FRESH), Ok(true));
        // A bound wallet's claim goes to its principal.
        let mut s2 = s.copy_full();
        let b = AddressBinding { principal_id: P, via: 1, ..Default::default() };
        typed::put(&mut s2, &keys::address_binding(&FRESH), &b).unwrap();
        let mut o = Overlay::new(&s2);
        let (h, w) = (TxHeader { principal: P, ..header_of(&FRESH) }, Signer::Wallet { address: FRESH });
        claim(&mut o, &cx(&h, &w, &p), &sorted(ids[..2].to_vec())).unwrap();
        assert_eq!(money::balance(&o, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529()), Ok(5 * ONE));
    }

    /// The claimant's proof from rule version 17 (founder-run champions)
    /// keeps the Receivable there: a champion's wallet, marked at version 2
    /// while its credits pended, stays marked when it claims them. Without
    /// the champions the version 1 record is written over it, as before.
    #[test]
    fn from_17_a_claim_keeps_a_champions_wallets_mark() {
        let (mut s, ids) = world();
        crate::champions::mark_wallet(&mut s, &FRESH).unwrap();
        let rk = keys::receivable(&FRESH);
        let marked = s.get(&rk).unwrap().unwrap();
        let (h, pre) = (header_of(&FRESH), Signer::PreIdentity { address: FRESH });
        let mut r = chain_tx::rules::Rules::with_later_ops([0; 32]);
        let mut d = chain_tx::versions::Definition::of(&r);
        chain_tx::champions::open(&mut d);
        r.define(&d);
        for (p, kept) in [(Params::new(r), true), (Params::with_later_ops(), false)] {
            assert_eq!(p.rules.champions(), kept);
            let mut o = Overlay::new(&s);
            claim(&mut o, &cx(&h, &pre, &p), &sorted(ids[..2].to_vec())).unwrap();
            assert_eq!(money::balance(&o, HolderKind::Address, &address_word(&FRESH), &p.currency_asset), Ok(5 * ONE));
            assert_eq!(o.get(&rk).unwrap().unwrap() == marked, kept, "from 17: {kept}");
        }
    }

    #[test]
    fn its_work_is_the_bodys() {
        let op = Op::PendingClaim(PendingClaim { pending_ids: vec![[1; 32], [2; 32], [3; 32]] });
        assert_eq!(crate::work::admission_op_work(&op, &crate::Params::with_later_ops()), Some(10_300 + 3 * 6_000));
    }

    #[test]
    fn a_session_key_stops_the_block() {
        let (s, ids) = world();
        let mut o = Overlay::new(&s);
        let (h, k, p) = (session_header(), session(live_grant()), Params::with_later_ops());
        let r = claim(&mut o, &cx(&h, &k, &p), &sorted(vec![ids[0]]));
        assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))));
        // So does step 9 for a keyType-2 header.
        assert!(matches!(
            admit(&s, &h, &sorted(vec![ids[0]]), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()),
            Err(Fail::Stop(_))
        ));
    }

    #[test]
    fn under_held_transfers_a_claim_meters_23_200_an_item_and_credits_the_address() {
        let p = Params::new(chain_tx::held_transfers::opened(chain_tx::rules::Rules::row7_preview([0; 32]), 11));
        let mut s = state();
        let sender = [0xe1; 20];
        let mut ids = vec![];
        for x in [2, 3] {
            let mut o = Overlay::new(&s);
            let Ok(Credited::Pending(id)) =
                money::credit_from_address(&mut o, &sender, &FRESH, x * ONE, &BLOCK, &p, &crate::meter::UNMETERED)
            else {
                panic!("held")
            };
            let d = o.into_diff();
            s.apply(&d).unwrap();
            ids.push(id);
        }
        // FRESH is bound to P: the claim still credits its address.
        let b = AddressBinding { principal_id: P, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&FRESH), &b).unwrap();
        let mut o = Overlay::new(&s);
        let (h, pre, m) = (header_of(&FRESH), Signer::PreIdentity { address: FRESH }, crate::meter::Meter::unlimited());
        claim(&mut o, &Cx { meter: &m, ..cx(&h, &pre, &p) }, &sorted(ids)).unwrap();
        assert_eq!(m.op_work(), 2 * 23_200);
        let cur = chain_tx::ids::asset_fake6529();
        assert_eq!(money::balance(&o, HolderKind::Address, &address_word(&FRESH), &cur), Ok(5 * ONE));
        assert_eq!(money::balance(&o, HolderKind::Principal, &P, &cur), Ok(0));
    }
}
