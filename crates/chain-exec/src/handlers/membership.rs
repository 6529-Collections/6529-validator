//! IDENTITY_JOIN (0x010F) and IDENTITY_REMOVE (0x0110), CHAIN-SPEC 1.14,
//! rule version 6: native membership.
//!
//! **IDENTITY_JOIN**: a bound wallet of p signs (entry 0, step 9's signer
//! resolution), and the joining `wallet` signs the same txId as entry 1,
//! role 4 JOINER, which step 8 recovered to `wallet` (chain-tx
//! `verify_signature`); the envelope wrote its Receivable.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `AddressBinding[wallet]` is absent | 0x2101, field 1 |
//! | 2 | `LeftAt[wallet]` absent, or its `from` p, or the block time at least `leftMs + rejoinWaitMs` | 0x210E, field 1 |
//! | 3 | `Principal[p].wallets` below `maxWalletsPerIdentity` | 0x210F, detail 0 |
//!
//! Effects: `wallet` bound to p (`membership::bind`), `via` 8 JOINED,
//! `boundCycle` `Meta.tdhCycleCurrent`; `LeftAt[wallet]` deleted. No money
//! moves: the joiner's address account, its balance, awards and validator
//! role stay its own.
//!
//! **IDENTITY_REMOVE**: a bound wallet of p removes itself. A wallet that
//! signs for p can't remove another wallet of p, so one key taken can't
//! take the identity's other wallets out of it.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `wallet` is the signing wallet (entry 0, step 9's signer), or, under identity policies, a policy is in force for p, whose POLICY rule step 9 has checked | 0x2112, field 1 |
//! | 2 | `AddressBinding[wallet]` exists and names p | 0x2111, field 1 |
//! | 3 | `Principal[p].wallets` at least 2 | 0x2110, detail 0 |
//!
//! Check 2 holds whenever check 1 does, since step 9 resolves the signer
//! to a wallet bound to p; it stays, as 1.14 writes it.
//!
//! Effects: `wallet` unbound (`membership::unbind`); `LeftAt[wallet] =
//! (tau, p)`; when `Principal.anchor` is `wallet`, the anchor becomes the
//! bound wallet of p with the lowest address, read from p's BoundAt list
//! after the swap, one read a remaining wallet at the rule set's read price
//! (5.4). The wallet's numbers, Nonce records and Receivable stay.
//!
//! **Under identity policies** (`Rules::identity_policies`, P61 1.9 under
//! native membership), while a policy is in force for p:
//! - IDENTITY_JOIN is a POLICY operation: entry 0 and the co-signers after
//!   the joiner meet the POLICY rule by the minimal-set rule (step 9), so a
//!   thief's one wallet cannot add wallets of its own.
//! - Check 1 lets a wallet name another wallet of p: removing another
//!   wallet is a POLICY operation, which step 9 has checked
//!   (`Admitted::policy_class`). A wallet removing itself is a POLICY
//!   operation too when a rule in force or pending names it, which step 9
//!   has checked (`envelope::self_removal_governed`); a wallet no rule
//!   names leaves alone.
//! - Every IDENTITY_REMOVE applies 1.9's unbinding rule
//!   (`membership::unbind_under`): a policy in force that names the wallet
//!   becomes ALL over its members still bound, `seq` + 1, a pending change
//!   deleted, and the record goes when no member is left; a pending
//!   change alone that names it goes. The handler reads p's AccountPolicy
//!   before check 1, 12 RU a byte or an absent read, and each other
//!   member's binding the rule reads at the read price; admission counts
//!   both at their most and the rewrite's growth
//!   (`work::unbinding_policy_most`, `POLICY_REWRITE_GROWTH_BYTES`).
//!
//! **Under the identity control rule** (`Rules::control_rule`), for an
//! identity with no policy in force, IDENTITY_JOIN and the removal of
//! another wallet are control changes (`control`): after the checks above,
//! every signer senior (0x2116), and signed by more than half of p's senior
//! wallets, or removing a probationary wallet, they apply at once, a join
//! binding its wallet `via` 9 MAJORITY; else they wait as a pending change
//! (0x2117 past its limits), which applies when due only if still valid.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::ops::{IdentityJoin, IdentityRemove};

use chain_tx::envelope::{CHANGE_JOIN, CHANGE_REMOVE};

use super::Cx;
use crate::control;
use crate::error::Fail;
use crate::membership;
use crate::signer::Signer;
use crate::typed::{self, Meta};

pub fn join(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityJoin) -> Result<(), Fail> {
    let (p, w) = (cx.header.principal, o.wallet);
    // 1.
    if crate::bindings::binding_of(&*s, &w)?.is_some() {
        return Err(Fail::field(codes::ADDRESS_BOUND, 1));
    }
    // Rule version 9's wallet rules (proposed, B5): a joiner with its own
    // policy fails 0x2212 naming field 1; its JOINER entry is one signature.
    crate::wallet::check_joiner(&*s, cx, &w)?;
    // 2.
    if membership::rejoin_waits(&*s, &w, Some(&p), cx.block.time_ms, cx.params.rejoin_wait_ms)? {
        return Err(Fail::field(codes::REJOIN_WAIT, 1));
    }
    // 3.
    let pr = membership::principal(&*s, &p)?;
    if pr.wallets >= cx.params.max_wallets_per_identity {
        return Err(Fail::field(codes::IDENTITY_FULL, 0));
    }
    // 4. Founder-run champions (rule version 17): a champion keeps exactly
    // one wallet, so none joins it (0x3153), by the flag on the Principal
    // check 3 reads. Every rule version before admits it as before.
    if cx.params.rules.champions() && pr.is_champion() {
        return Err(Fail::field(codes::CHAMPION_WALLET, 0));
    }
    // The identity control rule, for an identity with no policy in force:
    // p's AccountPolicy is read here, charged as made, 12 RU a byte or an
    // absent read.
    let no_policy = cx.params.rules.control_rule() && {
        let bytes = crate::tx::policy_read_bytes(&*s, &p)?;
        let prices = cx.params.prices();
        cx.meter.add(bytes.map_or(prices.absent(), chain_tx::work::policy_read))?;
        bytes.is_none()
    };
    if no_policy {
        let ws = control::standing_of(&*s, cx)?;
        return match control::decide(&*s, cx, &ws, CHANGE_JOIN, None)? {
            control::Outcome::AtOnce => {
                control::settle_lapsed(s, cx)?;
                let reads = control::join_effects(s, &p, &w, control::VIA_MAJORITY, cx.block.height, &cx.params.rules)?;
                cx.meter.add(reads.ru(cx.params.prices()))?;
                Ok(())
            }
            control::Outcome::Waits => control::propose(s, cx, CHANGE_JOIN, w, None),
        };
    }
    let cycle = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let ptdh_reads =
        membership::bind(s, &p, &w, membership::VIA_JOINED, cycle, cx.block.height, cx.params.rules.ptdh())?;
    // The pTDH row's mask upkeep (P65 sections 3 and 12), read as made.
    cx.meter.add(ptdh_reads.ru(cx.params.prices()))?;
    Ok(())
}

pub fn remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityRemove) -> Result<(), Fail> {
    let (p, w) = (cx.header.principal, o.wallet);
    let prices = cx.params.prices();
    // Under identity policies the handler reads p's AccountPolicy first,
    // for check 1 and for 1.9's unbinding rule, charged as made: 12 RU a
    // byte, or an absent read.
    let policies = cx.params.rules.identity_policies();
    let has_policy = if policies {
        // Under the strict reading (chain-tx's `wallet_record`) a record
        // that can't be p's fails here, 0x1002, before its read is charged
        // and before 1.9's unbinding rule reads it again
        // (`policy::record_for_handler`). Rule versions 9 to 11 read it
        // only there.
        if cx.params.rules.wallet_record_strict {
            crate::policy::record_for_handler(&*s, &cx.params.rules, &p)?;
        }
        let bytes = crate::tx::policy_read_bytes(&*s, &p)?;
        cx.meter.add(bytes.map_or(prices.absent(), chain_tx::work::policy_read))?;
        bytes.is_some()
    } else {
        false
    };
    // 1. A wallet removes itself. IDENTITY_REMOVE is wallet-only (chain-tx
    // membership's wallet_only_ops), so the signer is a wallet. Under
    // identity policies it may name another wallet of p while a policy is
    // in force for p: step 9 has then checked the POLICY rule
    // (`Admitted::policy_class`). Under the identity control rule, with no
    // policy in force, naming another wallet is a control change.
    let control = cx.params.rules.control_rule() && !has_policy;
    let mut other = false;
    let by_wallet = match cx.signer {
        Signer::Wallet { address } => {
            other = *address != w;
            *address == w || has_policy || control
        }
        _ => false,
    };
    if !by_wallet {
        return Err(Fail::field(codes::REMOVE_NOT_SELF, 1));
    }
    // 2.
    if crate::bindings::binding_of(&*s, &w)?.is_none_or(|b| b.principal_id != p) {
        return Err(Fail::field(codes::NOT_IN_IDENTITY, 1));
    }
    // 3.
    let pr = membership::principal(&*s, &p)?;
    if pr.wallets < 2 {
        return Err(Fail::field(codes::LAST_WALLET, 0));
    }
    // From rule version 11, a principal whose key holds a wallet's own
    // rules is refused (0x0209, header field 2) before the unbinding rule
    // reads it; below it that read stops, as before. Neither is reached: no
    // Principal sits at an address word.
    crate::policy::refuse_wallet_rules(&*s, crate::policy::fail_closed_only(&cx.params.rules), &p)?;
    // The identity control rule's decision for the removal of another
    // wallet with no policy in force.
    if control && other {
        let ws = control::standing_of(&*s, cx)?;
        if control::decide(&*s, cx, &ws, CHANGE_REMOVE, Some(&w))? == control::Outcome::Waits {
            return control::propose(s, cx, CHANGE_REMOVE, w, None);
        }
        control::settle_lapsed(s, cx)?;
    }
    // Under identity policies, 1.9's unbinding rule with it, its members'
    // bindings read at the read price; then the anchor's move over p's
    // BoundAt entries.
    let done = control::remove_effects(s, &p, &w, cx.block.time_ms, &cx.params.rules)?;
    cx.meter.add(done.ptdh.ru(prices))?;
    cx.meter.add(prices.read() * done.bindings)?;
    cx.meter.add(prices.read() * done.anchor)?;
    // Rule version 12: the validator seat's read of ValidatorSeat[p].
    cx.meter.add(prices.read() * done.seat)?;
    Ok(())
}

/// IDENTITY_EXIT's effects for wallet `w` of `p` (rule version 10,
/// `identity_extras::exit`), once its checks have passed: IDENTITY_REMOVE's
/// (`control::remove_effects`, the one copy of them), each read metered as
/// IDENTITY_REMOVE meters it: `w` unbound, under identity policies with
/// 1.9's unbinding rule, its members' bindings read at the read price;
/// `LeftAt[w] = (tau, p)`; and the anchor moved to p's lowest bound address
/// when it was `w`. IDENTITY_EXIT charges p's AccountPolicy read itself.
/// Each caller has refused a principal whose key holds a wallet's own
/// rules first, naming its own field (`fail_closed`).
pub(crate) fn leave(s: &mut dyn StateWrite, cx: &Cx<'_>, p: &chain_tx::hash::B32, w: &[u8; 20]) -> Result<(), Fail> {
    let prices = cx.params.prices();
    let done = control::remove_effects(s, p, w, cx.block.time_ms, &cx.params.rules)?;
    cx.meter.add(done.ptdh.ru(prices))?;
    cx.meter.add(prices.read() * done.bindings)?;
    cx.meter.add(prices.read() * done.anchor)?;
    // Rule version 12: the validator seat's read of ValidatorSeat[p], as
    // IDENTITY_REMOVE charges it.
    cx.meter.add(prices.read() * done.seat)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::typed::{AddressBinding, Balance, Capability, LeftAt, MembershipLog, Principal};
    use chain_state::keys::HolderKind;
    use chain_state::{records, Overlay, State, StateView};
    use chain_tx::hash::{address_word, B32};
    use chain_tx::rules::Rules;

    const W2: [u8; 20] = [0x02; 20];
    const W3: [u8; 20] = [0x03; 20];
    const Q: B32 = [0xb2; 32];
    /// Row 6's rejoinWaitMs, a day (owner, 22 Nov: 30 days "too strict").
    const WAIT: u64 = 86_400_000;

    fn params() -> Params {
        Params::new(Rules::row6_preview([0; 32]))
    }

    /// P with ADDR bound by `membership::bind`, ADDR the anchor; day 9.
    fn world() -> State {
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: ADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        membership::bind(&mut s, &P, &ADDR, AddressBinding::ANCHOR, 0, 1, false).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        s
    }

    fn run_join(s: &mut dyn StateWrite, wallet: [u8; 20], p: &Params) -> Result<(), Fail> {
        let h =
            chain_tx::header::TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..Default::default() };
        let signer = Signer::Wallet { address: ADDR };
        let m = crate::meter::Meter::unlimited();
        join(s, &Cx { meter: &m, ..cx(&h, &signer, p) }, &IdentityJoin { wallet })
    }

    fn run_remove(s: &mut dyn StateWrite, by: [u8; 20], wallet: [u8; 20], p: &Params) -> Result<u64, Fail> {
        let h =
            chain_tx::header::TxHeader { principal: P, key_type: 1, key_id: address_word(&by), ..Default::default() };
        let signer = Signer::Wallet { address: by };
        let m = crate::meter::Meter::unlimited();
        remove(s, &Cx { meter: &m, ..cx(&h, &signer, p) }, &IdentityRemove { wallet }).map(|()| m.op_work())
    }

    /// An IDENTITY_REMOVE by a principal at an address account whose key
    /// holds its wallet's own rules, under identity policies: from rule
    /// version 11 (`fail_closed`) refused 0x0209 naming header field 2
    /// before the unbinding rule reads the key; below it that read stops,
    /// as before. No Principal sits at an address word, so neither is
    /// reached.
    #[test]
    fn a_removal_for_an_address_account_with_a_wallets_rules_is_refused_from_rule_version_11() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::shared::{PolicyMember, PolicyNode};
        use chain_tx::wallet_rules::WalletPolicy;
        let x = [0x5d; 20];
        let pa = address_word(&x);
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: ADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&pa), &pr).unwrap();
        membership::bind(&mut s, &pa, &ADDR, AddressBinding::ANCHOR, 0, 1, false).unwrap();
        membership::bind(&mut s, &pa, &W2, membership::VIA_JOINED, 0, 1, false).unwrap();
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&W3) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        wallet::put(&mut s, &x, &WalletRecord::first(wp), false).unwrap();
        let ten = Params::new(Rules::row9_preview([0; 32]));
        assert!(ten.rules.identity_policies() && !ten.rules.fail_closed());
        let eleven = Params::new(ten.rules.clone().with_fail_closed());
        let run = |p: &Params| {
            let h = chain_tx::header::TxHeader {
                principal: pa,
                key_type: 1,
                key_id: address_word(&ADDR),
                ..Default::default()
            };
            let signer = Signer::Wallet { address: ADDR };
            let m = crate::meter::Meter::unlimited();
            let mut o = Overlay::new(&s);
            remove(&mut o, &Cx { meter: &m, ..cx(&h, &signer, p) }, &IdentityRemove { wallet: ADDR })
        };
        let r = run(&ten);
        assert!(matches!(r, Err(Fail::Stop(_))), "below rule version 11, as before: {r:?}");
        assert_eq!(run(&eleven), Err(Fail::Rule(chain_tx::codes::Reject::header(codes::PRINCIPAL_INACTIVE, 2))));
    }

    fn binding(v: &dyn StateView, w: &[u8; 20]) -> Option<AddressBinding> {
        crate::bindings::binding_of(v, w).unwrap()
    }

    #[test]
    fn a_join_binds_the_wallet_and_moves_no_money() {
        let mut s = world();
        let asset = chain_tx::ids::asset_fake6529();
        let bal = keys::balance(HolderKind::Address, &address_word(&W2), &asset);
        typed::put(&mut s, &bal, &Balance { amount: 40 }).unwrap();
        let p = params();
        let before = membership::log(&s).unwrap();
        run_join(&mut s, W2, &p).unwrap();
        assert_eq!(
            binding(&s, &W2),
            Some(AddressBinding {
                principal_id: P,
                via: membership::VIA_JOINED,
                cid: [0; 32],
                bound_cycle: 9,
                index: 1
            })
        );
        assert_eq!(typed::get::<Balance, _>(&s, &bal).unwrap().amount, 40, "the joiner's balance stays its own");
        assert!(!records::exists(&s, &keys::balance(HolderKind::Principal, &P, &asset)).unwrap());
        assert_eq!(membership::log(&s).unwrap(), before.append(MembershipLog::BIND, &P, &W2).unwrap());
        assert_eq!(membership::principal(&s, &P).unwrap().wallets, 2);
    }

    #[test]
    fn a_joins_refusals_in_order() {
        let p = params();
        assert_eq!(p.rejoin_wait_ms, WAIT, "row 6's entry");
        // 1. Bound already, here or elsewhere: 0x2101, field 1.
        let mut s = world();
        assert_eq!(run_join(&mut Overlay::new(&s), ADDR, &p), Err(Fail::field(codes::ADDRESS_BOUND, 1)));
        // 2. In its wait from another identity: 0x210E, field 1; from P none.
        membership::set_left(&mut s, &W2, BLOCK.time_ms - 1, &Q).unwrap();
        assert_eq!(run_join(&mut Overlay::new(&s), W2, &p), Err(Fail::field(codes::REJOIN_WAIT, 1)));
        membership::set_left(&mut s, &W2, BLOCK.time_ms - WAIT, &Q).unwrap();
        assert_eq!(run_join(&mut Overlay::new(&s), W2, &p), Ok(()), "the wait over");
        membership::set_left(&mut s, &W2, BLOCK.time_ms - 1, &P).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(run_join(&mut o, W2, &p), Ok(()), "rejoining the identity it left");
        assert_eq!(membership::left(&o, &W2), Ok(None), "LeftAt deleted on binding");
        // 1 before 2: a bound wallet in its wait is 0x2101.
        membership::set_left(&mut s, &ADDR, BLOCK.time_ms - 1, &Q).unwrap();
        assert_eq!(run_join(&mut Overlay::new(&s), ADDR, &p), Err(Fail::field(codes::ADDRESS_BOUND, 1)));
        // 3. Full at maxWalletsPerIdentity: 0x210F, detail 0.
        let mut full = world();
        for i in 1..16u8 {
            membership::bind(&mut full, &P, &[0x40 + i; 20], membership::VIA_JOINED, 0, 2, false).unwrap();
        }
        assert_eq!(membership::principal(&full, &P).unwrap().wallets, 16);
        assert_eq!(run_join(&mut Overlay::new(&full), W3, &p), Err(Fail::field(codes::IDENTITY_FULL, 0)));
    }

    #[test]
    fn a_join_reads_max_wallets_in_force() {
        // 13.17: maxWalletsPerIdentity is row 6's entry value, 16 or 4 at
        // the cut. At 4 the fifth wallet is refused 0x210F; a later entry
        // raising it to 5 lets it join; one lowering it to 4 again unbinds
        // nothing, and refuses the next.
        let mut p4 = params();
        p4.rules.apply_params(&chain_tx::membership::entry_params_with([0; 32], 4)).unwrap();
        let mut s = world();
        for i in 1..4u8 {
            assert_eq!(run_join(&mut s, [0x40 + i; 20], &p4), Ok(()));
        }
        assert_eq!(run_join(&mut Overlay::new(&s), W3, &p4), Err(Fail::field(codes::IDENTITY_FULL, 0)));
        let p5 = Params::new(chain_tx::rules::Rules { max_wallets_per_identity: 5, ..p4.rules.clone() });
        assert_eq!(run_join(&mut s, W3, &p5), Ok(()));
        assert_eq!(membership::principal(&s, &P).unwrap().wallets, 5);
        assert_eq!(run_join(&mut Overlay::new(&s), [0x0f; 20], &p4), Err(Fail::field(codes::IDENTITY_FULL, 0)));
        assert_eq!(membership::principal(&s, &P).unwrap().wallets, 5, "a lower value unbinds nothing");
    }

    #[test]
    fn a_remove_unbinds_starts_the_wait_and_moves_the_anchor() {
        let p = params();
        let mut s = world();
        run_join(&mut s, [0x09; 20], &p).unwrap();
        run_join(&mut s, W3, &p).unwrap();
        // A wallet that isn't the anchor removes itself: no anchor move, no
        // read.
        let mut o = Overlay::new(&s);
        assert_eq!(run_remove(&mut o, [0x09; 20], [0x09; 20], &p), Ok(0));
        assert_eq!(binding(&o, &[0x09; 20]), None);
        assert_eq!(membership::left(&o, &[0x09; 20]), Ok(Some(LeftAt { left_ms: BLOCK.time_ms, from: P })));
        assert_eq!(membership::principal(&o, &P).unwrap().anchor, ADDR);
        // The anchor removes itself: the lowest remaining address, W3 (0x03..)
        // below 0x09.., is the anchor; two entries read at 3,700.
        let mut o = Overlay::new(&s);
        assert_eq!(run_remove(&mut o, ADDR, ADDR, &p), Ok(2 * p.prices().read()));
        assert_eq!(membership::principal(&o, &P).unwrap().anchor, W3);
        assert_eq!(membership::principal(&o, &P).unwrap().wallets, 2);
        let log = membership::log(&o).unwrap();
        assert_eq!((log.changes, log.wallets), (4, 2), "three BINDs and an UNBIND");
    }

    #[test]
    fn a_removes_refusals_in_order() {
        let p = params();
        let mut s = world();
        // 1. A wallet other than the signer's: 0x2112, field 1, whether the
        // named wallet is bound to p, to another identity or to none.
        assert_eq!(run_remove(&mut Overlay::new(&s), ADDR, W2, &p), Err(Fail::field(codes::REMOVE_NOT_SELF, 1)));
        run_join(&mut s, W3, &p).unwrap();
        assert_eq!(run_remove(&mut Overlay::new(&s), ADDR, W3, &p), Err(Fail::field(codes::REMOVE_NOT_SELF, 1)));
        assert_eq!(run_remove(&mut Overlay::new(&s), W3, ADDR, &p), Err(Fail::field(codes::REMOVE_NOT_SELF, 1)));
        typed::put(&mut s, &keys::principal(&Q), &Principal { kind: 1, status: 1, anchor: W2, ..Principal::default() })
            .unwrap();
        membership::bind(&mut s, &Q, &W2, AddressBinding::ANCHOR, 0, 1, false).unwrap();
        assert_eq!(run_remove(&mut Overlay::new(&s), ADDR, W2, &p), Err(Fail::field(codes::REMOVE_NOT_SELF, 1)));
        // 2. The signing wallet bound to another identity: 0x2111, field 1
        // (step 9 refuses that signer first on the chain; the handler still
        // checks it).
        assert_eq!(run_remove(&mut Overlay::new(&s), W2, W2, &p), Err(Fail::field(codes::NOT_IN_IDENTITY, 1)));
        // 3. The last wallet: 0x2110, detail 0.
        run_remove(&mut s, W3, W3, &p).unwrap();
        assert_eq!(run_remove(&mut Overlay::new(&s), ADDR, ADDR, &p), Err(Fail::field(codes::LAST_WALLET, 0)));
    }

    /// Check 1 reads the signer's kind as well as its address: a session
    /// key, a shared account's member and a wallet before its identity are
    /// each refused 0x2112, field 1, the member and the pre-identity wallet
    /// naming the very wallet the removal names. On the chain admission
    /// refuses the session key first (wallet-only, 0x020D) and step 9 the
    /// other two; the handler still checks.
    #[test]
    fn a_remove_signed_by_anything_but_that_wallet_is_refused_first() {
        let p = params();
        let mut s = world();
        run_join(&mut s, W3, &p).unwrap();
        let by_wallet =
            chain_tx::header::TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..Default::default() };
        for (h, signer) in [
            (session_header(), session(Capability::default())),
            (by_wallet.clone(), Signer::Member { address: ADDR }),
            (by_wallet, Signer::PreIdentity { address: ADDR }),
        ] {
            let m = crate::meter::Meter::unlimited();
            let r = remove(
                &mut Overlay::new(&s),
                &Cx { meter: &m, ..cx(&h, &signer, &p) },
                &IdentityRemove { wallet: ADDR },
            );
            assert_eq!(r, Err(Fail::field(codes::REMOVE_NOT_SELF, 1)), "{signer:?}");
        }
    }
}
