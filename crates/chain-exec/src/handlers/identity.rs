//! IDENTITY_CREATE (0x0101, P40 §6.1; CHAIN-SPEC §5.5 and 1.6).
//!
//! Signed by a wallet `a` before its identity exists (principal zero).
//! The new principal is `p = ObjectId(txId, 0, 0x0101)`, and its wallets
//! are the cluster C of a on the day execution reads: `tdhCluster(N, cid)`
//! for the cid of `tdhLeaf(N, a)`, or `{a}` when a has no leaf.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 0 | A TDH day has been applied (`Meta.tdhCycleCurrent` above 0) | 0x210A |
//! | 1 | `AddressBinding[a]` is absent | 0x2101 |
//! | 2 | No wallet of C is bound | 0x2102 |
//! | 3 | With `legacyId`: its LegacyId holds a reservation and no principal | 0x2105, field 1 |
//! | 4 | With `legacyId`: a wallet of C is one of the reservation's | 0x2106, field 1 |
//! | 5 | With `legacyId`: tau is before the reservation's end | 0x2107, field 1 |
//! | 6 | Without `legacyId`, with a handle: the handle is absent, or RESERVED until tau or before | 0x2103 if CLAIMED, 0x2104 if RESERVED; field 2 |
//!
//! Ruling (spec lane, 2026-11-09): the checks run 0x210A first, then P40's
//! 1 to 6. p is new, since txIds are unique, so no check covers an
//! existing one: a principal already at p is an invariant breach that
//! stops the block. A failed create still writes the envelope's records,
//! the signer's Nonce and Receivable.
//!
//! There are no imports, so no UNADOPTED holder and no marker binding: a
//! LegacyId's principal is zero until adopted. Legacy adoption is
//! CHAIN-SPEC 5.5's (vector `adoption`): step 6 refuses a
//! `handle` beside a `legacyId` (0x010D, field 2), so the new identity
//! takes the reservation's handle, and check 4 reads no `cid`.
//!
//! Effects:
//! - `Principal[p]` = PERSON, ACTIVE, created at h, anchor a, its handle,
//!   `wallets` the wallets bound, and p's PRINCIPAL number;
//! - a, then the other wallets of C ascending, up to
//!   maxWalletsPerIdentity, each bound as CHAIN-SPEC 5.7 binds one, at
//!   BoundAt indexes 0 to |C| - 1: `AddressBinding[w] = (p, ANCHOR for a
//!   else CLUSTER, cid, 0, index)`, PrincipalAddress, BoundAt, w's
//!   BOUND_ADDRESS number, and `Balance[ADDRESS w]` moved to
//!   `Balance[PRINCIPAL p]`. `boundCycle` 0 makes each senior from the
//!   start (5.5);
//! - adopting `legacyId`: its handle CLAIMED by p, `LegacyId.objectId = p`
//!   and the reservation cleared; otherwise a non-empty handle CLAIMED by
//!   p;
//! - a non-empty `profileDocCid`: `Profile[p] = (1, docCid, h)`.
//!
//! Its opWork adds 3,000 per wallet bound after the first, as it binds
//! (`cx.meter`).
//!
//! The payer is a's address balance: section 6 reserves the fee from it
//! before the handler, and the unused reservation returns after step 5,
//! outside the meter, to p, or to a's address when the handler failed
//! (`fees::pay`, 6.3). The handler itself moves the address's whole
//! balance, the reservation already out of it, with the wallet.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::ZERO32;
use chain_tx::ids::{self, kind};
use chain_tx::ops::IdentityCreate;

use super::handle::handle_key;
use super::Cx;
use crate::bindings;
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::signer::Signer;
use crate::tdh;
use crate::typed::{self, AddressBinding, Handle, LegacyId, Principal, Profile};
use crate::work::IDENTITY_PER_EXTRA_WALLET;

/// CHAIN-SPEC §5.5's TDH_NOT_APPLIED, 0x210A by the spec lane's ruling of
/// 2026-11-08, since P40 gives 0x2108 to ANCHOR_NOT_BOUND (and 0x2109 is
/// IDENTITY_HELD).
pub use chain_tx::codes::TDH_NOT_APPLIED;

pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityCreate) -> Result<(), Fail> {
    let Signer::PreIdentity { address: a } = *cx.signer else {
        return Err(Fail::Stop(ExecError::Invariant("IDENTITY_CREATE signed by other than principal zero")));
    };
    if cx.params.native_membership() {
        return create_native(s, cx, o, a);
    }
    let (tau, height) = (cx.block.time_ms, cx.block.height);
    let Some(day) = tdh::current_day(&*s)? else { return Err(Fail::field(TDH_NOT_APPLIED, 0)) };
    let p = ids::object_id(cx.tx_id, 0, kind::PRINCIPAL);
    // Ruling (spec lane, 2026-11-09): p comes from txId, so no check covers
    // an existing principal; one there is an invariant breach.
    if records::exists(&*s, &keys::principal(&p))? {
        return Err(Fail::Stop(ExecError::Invariant("IDENTITY_CREATE's new principal exists already")));
    }
    // 1, 2.
    let bound = |s: &dyn StateWrite, w: &[u8; 20]| records::exists(s, &keys::address_binding(w));
    if bound(&*s, &a)? {
        return Err(Fail::field(codes::ADDRESS_BOUND, 0));
    }
    // Assumption: a wallet with no leaf binds with cid zero.
    let (cid, cluster) = match cx.tdh.leaf(&day, &a)? {
        // 5.2: a cluster above 16 wallets reads as {a}; a keeps its cid.
        Some(leaf) if tdh::reads_alone(&leaf) => (leaf.cid, vec![a]),
        Some(leaf) => (leaf.cid, tdh::cluster_of(cx.tdh, &day, &leaf)?.iter().map(|l| l.wallet).collect()),
        None => (ZERO32, vec![a]),
    };
    for w in &cluster {
        if bound(&*s, w)? {
            return Err(Fail::field(codes::CLUSTER_BOUND, 0));
        }
    }
    // 3-5, or 6.
    let adopting = o.legacy_id != [0; 16];
    let lk = keys::legacy_id(LegacyId::PROFILE, &o.legacy_id);
    let handle = if adopting {
        let LegacyId { object_id, reservation } = typed::get::<LegacyId, _>(&*s, &lk)?;
        let Some(r) = reservation.filter(|_| object_id == ZERO32) else {
            return Err(Fail::field(codes::LEGACY_UNKNOWN, 1));
        };
        if !cluster.iter().any(|w| r.wallets.contains(w)) {
            return Err(Fail::field(codes::LEGACY_SIGNER, 1));
        }
        if tau >= r.reserved_until {
            return Err(Fail::field(codes::LEGACY_EXPIRED, 1));
        }
        r.handle
    } else {
        if !o.handle.is_empty() {
            let held = typed::get::<Handle, _>(&*s, &handle_key(&o.handle)?)?;
            match held.status {
                Handle::CLAIMED => return Err(Fail::field(codes::HANDLE_TAKEN, 2)),
                Handle::RESERVED if held.reserved_until > tau => return Err(Fail::field(codes::HANDLE_RESERVED, 2)),
                _ => {}
            }
        }
        o.handle.clone()
    };

    // The wallets: a, then the rest ascending, up to the limit.
    let mut wallets = vec![a];
    let mut rest: Vec<[u8; 20]> = cluster.into_iter().filter(|w| *w != a).collect();
    rest.sort_unstable();
    wallets.extend(rest);
    wallets.truncate(usize::from(cx.params.max_wallets_per_identity).max(1));
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &p, height)?;
    let principal = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: height,
        anchor: a,
        handle: handle.clone(),
        ..Principal::default()
    };
    typed::put(s, &keys::principal(&p), &principal)?;
    for (i, w) in wallets.iter().enumerate() {
        // CHAIN-SPEC 5.4: 3,000 per wallet after the first, as it binds.
        if i > 0 {
            cx.meter.add(IDENTITY_PER_EXTRA_WALLET)?;
        }
        let via = if i == 0 { AddressBinding::ANCHOR } else { AddressBinding::CLUSTER };
        // 1.13: each binding reads the wallet's AwardDelivery and moves its
        // claimable, and 5.7 moves its address account's incident state:
        // metered after its writes.
        let moved = bindings::bind(s, &p, w, via, cid, 0, height, &cx.params.currency_asset)?;
        cx.meter.add(moved)?;
    }

    if !handle.is_empty() {
        let h = Handle { principal_id: p, status: Handle::CLAIMED, since: tau, reserved_until: 0 };
        typed::put(s, &handle_key(&handle)?, &h)?;
    }
    if adopting {
        typed::put(s, &lk, &LegacyId { object_id: p, reservation: None })?;
    }
    if !o.profile_doc_cid.is_empty() {
        let pr = Profile { version: 1, doc_cid: o.profile_doc_cid.clone(), updated_height: height };
        typed::put(s, &keys::profile(&p), &pr)?;
    }
    Ok(())
}

/// IDENTITY_CREATE under native membership (CHAIN-SPEC 1.14, rule version
/// 6): it binds the signer `a` alone, whatever a's TDH cluster, and moves
/// no money. Step 6 has refused a `legacyId` (no adoption: 0x010D, field
/// 1); step 9 has no lag check (neither 0x020A nor 0x210A).
///
/// | # | Check, in order | On failure |
/// | ---: | --- | --- |
/// | 1 | `AddressBinding[a]` is absent | 0x2101, detail 0 |
/// | 2 | `LeftAt[a]` absent, or the block time at least `leftMs + rejoinWaitMs` | 0x210E, detail 0 |
/// | 3 | A non-empty handle is absent, or RESERVED until tau or before | 0x2103 if CLAIMED, 0x2104 if RESERVED; field 2 |
///
/// Effects: p = `ObjectId(txId, 0, 0x0101)`, `Principal[p]` (PERSON,
/// ACTIVE, h, anchor a, the handle) and its PRINCIPAL number; a bound to p
/// (`membership::bind`), `via` 1 ANCHOR, `boundCycle` 0 (from rule version
/// 8 the TDH day, `Meta.tdhCycleCurrent`), index 0, its
/// LeftAt deleted; the handle CLAIMED by p; a non-empty CID's
/// `Profile[p]`. `Balance[ADDRESS a]`, its claimable and AwardDelivery
/// stay; the fee's unused reservation returns to `Balance[ADDRESS a]`
/// (`fees::pay`); p starts at 0.
fn create_native(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityCreate, a: [u8; 20]) -> Result<(), Fail> {
    let (tau, height) = (cx.block.time_ms, cx.block.height);
    if o.legacy_id != [0; 16] {
        return Err(Fail::Stop(ExecError::Invariant("a legacyId step 6 refuses under native membership")));
    }
    let p = ids::object_id(cx.tx_id, 0, kind::PRINCIPAL);
    if records::exists(&*s, &keys::principal(&p))? {
        return Err(Fail::Stop(ExecError::Invariant("IDENTITY_CREATE's new principal exists already")));
    }
    // 1.
    if records::exists(&*s, &keys::address_binding(&a))? {
        return Err(Fail::field(codes::ADDRESS_BOUND, 0));
    }
    // 2.
    if crate::membership::rejoin_waits(&*s, &a, None, tau, cx.params.rejoin_wait_ms)? {
        return Err(Fail::field(codes::REJOIN_WAIT, 0));
    }
    // 3.
    if !o.handle.is_empty() {
        let held = typed::get::<Handle, _>(&*s, &handle_key(&o.handle)?)?;
        match held.status {
            Handle::CLAIMED => return Err(Fail::field(codes::HANDLE_TAKEN, 2)),
            Handle::RESERVED if held.reserved_until > tau => return Err(Fail::field(codes::HANDLE_RESERVED, 2)),
            _ => {}
        }
    }
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &p, height)?;
    let principal = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: height,
        anchor: a,
        handle: o.handle.clone(),
        ..Principal::default()
    };
    typed::put(s, &keys::principal(&p), &principal)?;
    // Rule version 8 (P61, handle limits): the anchor's boundCycle is the
    // TDH day, as IDENTITY_JOIN's is, so it seasons from now
    // (`cap::seasoned_wallets`); the Meta read is in the opWork. 0 before.
    let cycle = match cx.params.rules.handle_limits() {
        true => typed::get::<typed::Meta, _>(&*s, &keys::meta())?.tdh_cycle_current,
        false => 0,
    };
    let ptdh_reads = crate::membership::bind(s, &p, &a, AddressBinding::ANCHOR, cycle, height, cx.params.rules.ptdh())?;
    // The pTDH row's mask upkeep (P65 sections 3 and 12), read as made.
    cx.meter.add(ptdh_reads.ru(cx.params.prices()))?;
    if !o.handle.is_empty() {
        let h = Handle { principal_id: p, status: Handle::CLAIMED, since: tau, reserved_until: 0 };
        typed::put(s, &handle_key(&o.handle)?, &h)?;
    }
    if !o.profile_doc_cid.is_empty() {
        let pr = Profile { version: 1, doc_cid: o.profile_doc_cid.clone(), updated_height: height };
        typed::put(s, &keys::profile(&p), &pr)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{Balance, BoundAt, Meta, Reservation, TdhDay};
    use chain_econ::delivery::work::READ;
    use chain_state::keys::HolderKind;
    use chain_state::{Overlay, State, StateView};
    use chain_tx::hash::{address_word, B32};
    use chain_tx::work::INCIDENT_MOVE;

    const A: [u8; 20] = [0x0a; 20];
    const B: [u8; 20] = [0x0b; 20];
    const C: [u8; 20] = [0x0c; 20];
    const CID: B32 = [0xc1; 32];

    fn leaf(w: [u8; 20], n: u8) -> TdhLeaf {
        TdhLeaf { wallet: w, cid: CID, identity_tdh: 900, wallet_tdh: 300, wallet_count: n }
    }

    /// Day 9 applied, where `cluster` share one cid.
    fn world(cluster: &[[u8; 20]]) -> (State, HeldLists) {
        let mut s = State::new();
        let mut lists = HeldLists::new();
        let leaves: Vec<TdhLeaf> = cluster.iter().map(|w| leaf(*w, cluster.len() as u8)).collect();
        let (wallet_root, changes_root) = lists.insert(9, leaves, vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: cluster.len() as u32, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(9), &day).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        (s, lists)
    }

    fn op(handle: &str) -> IdentityCreate {
        IdentityCreate { legacy_id: [0; 16], handle: handle.into(), profile_doc_cid: vec![] }
    }

    /// The handler's result, and on success the opWork it added: 3,000
    /// per wallet after the first.
    fn run(s: &mut dyn StateWrite, lists: &HeldLists, a: [u8; 20], o: &IdentityCreate) -> Result<u64, Fail> {
        let h = chain_tx::header::TxHeader { key_type: 1, key_id: address_word(&a), ..Default::default() };
        let signer = Signer::PreIdentity { address: a };
        let (p, m) = (Params::with_later_ops(), crate::meter::Meter::unlimited());
        let c = Cx { tdh: lists, meter: &m, ..cx(&h, &signer, &p) };
        create(s, &c, o).map(|()| m.op_work())
    }

    fn new_p() -> B32 {
        ids::object_id(&TX_ID, 0, kind::PRINCIPAL)
    }

    fn binding(v: &dyn StateView, w: &[u8; 20]) -> AddressBinding {
        typed::get::<AddressBinding, _>(v, &keys::address_binding(w)).unwrap()
    }

    /// The native variant's run under rule version 6's rule set
    /// (`Rules::row6_preview`), with no TDH day applied: none is read.
    fn run_native(s: &mut dyn StateWrite, a: [u8; 20], o: &IdentityCreate) -> Result<u64, Fail> {
        let h = chain_tx::header::TxHeader { key_type: 1, key_id: address_word(&a), ..Default::default() };
        let signer = Signer::PreIdentity { address: a };
        let p = Params::new(chain_tx::rules::Rules::row6_preview([0; 32]));
        let m = crate::meter::Meter::unlimited();
        create(s, &Cx { meter: &m, ..cx(&h, &signer, &p) }, o).map(|()| m.op_work())
    }

    #[test]
    fn the_native_create_binds_the_signer_alone_and_moves_no_money() {
        // 1.14: a's cluster on the TDH day is {A, B, C}; only A binds, A's
        // balance stays its address account's, and p starts at 0.
        let (mut s, _) = world(&[A, B, C]);
        let asset = ids::asset_fake6529();
        let bal = |k: HolderKind, id: &B32| keys::balance(k, id, &asset);
        typed::put(&mut s, &bal(HolderKind::Address, &address_word(&A)), &Balance { amount: 5 }).unwrap();
        let mut o = Overlay::new(&s);
        // A CIDv1, raw codec, sha2-256 (P40 5.2); the handler stores it as given.
        let doc: Vec<u8> = [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat();
        let body = IdentityCreate { profile_doc_cid: doc.clone(), ..op("gina_7") };
        assert_eq!(run_native(&mut o, A, &body), Ok(0), "no per-wallet work");
        let p = new_p();
        let pr = typed::get::<Principal, _>(&o, &keys::principal(&p)).unwrap();
        assert_eq!((pr.kind, pr.status, pr.anchor, pr.handle.as_str(), pr.wallets), (1, 1, A, "gina_7", 1));
        assert_eq!(binding(&o, &A), AddressBinding { principal_id: p, via: 1, cid: ZERO32, bound_cycle: 0, index: 0 });
        assert!(
            !records::exists(&o, &keys::address_binding(&B)).unwrap()
                && !records::exists(&o, &keys::address_binding(&C)).unwrap()
        );
        assert_eq!(typed::get::<Balance, _>(&o, &bal(HolderKind::Address, &address_word(&A))).unwrap().amount, 5);
        assert!(!records::exists(&o, &bal(HolderKind::Principal, &p)).unwrap());
        assert_eq!(typed::get::<Profile, _>(&o, &keys::profile(&p)).unwrap().doc_cid, doc);
        let h = typed::get::<Handle, _>(&o, &handle_key("gina_7").unwrap()).unwrap();
        assert_eq!((h.principal_id, h.status, h.since), (p, Handle::CLAIMED, BLOCK.time_ms));
        let log = crate::membership::log(&o).unwrap();
        assert_eq!(log, crate::typed::MembershipLog::default().append(1, &p, &A).unwrap());
    }

    #[test]
    fn the_native_creates_refusals_in_order() {
        let (mut s, _) = world(&[A]);
        // 1. A bound signer: 0x2101, detail 0.
        let q: B32 = [0x77; 32];
        typed::put(&mut s, &keys::principal(&q), &Principal { kind: 1, status: 1, anchor: B, ..Principal::default() })
            .unwrap();
        crate::membership::bind(&mut s, &q, &B, AddressBinding::ANCHOR, 0, 1, false).unwrap();
        assert_eq!(run_native(&mut Overlay::new(&s), B, &op("")), Err(Fail::field(codes::ADDRESS_BOUND, 0)));
        // 2. In its wait: 0x210E, detail 0; at the wait's end it passes.
        // Row 6's rejoinWaitMs, a day (owner, 22 Nov).
        let wait = chain_tx::rules::Rules::row6_preview([0; 32]).rejoin_wait_ms;
        assert_eq!(wait, 86_400_000);
        crate::membership::set_left(&mut s, &A, BLOCK.time_ms - wait + 1, &q).unwrap();
        assert_eq!(run_native(&mut Overlay::new(&s), A, &op("")), Err(Fail::field(codes::REJOIN_WAIT, 0)));
        let mut done = s.copy_full();
        crate::membership::set_left(&mut done, &A, BLOCK.time_ms - wait, &q).unwrap();
        let mut o = Overlay::new(&done);
        assert_eq!(run_native(&mut o, A, &op("")), Ok(0));
        assert_eq!(crate::membership::left(&o, &A), Ok(None), "LeftAt deleted");
        // 3. A taken and a reserved handle: field 2.
        let claimed = Handle { principal_id: q, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
        typed::put(&mut done, &handle_key("taken_1").unwrap(), &claimed).unwrap();
        let reserved = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 1, reserved_until: u64::MAX };
        typed::put(&mut done, &handle_key("held_1").unwrap(), &reserved).unwrap();
        assert_eq!(run_native(&mut Overlay::new(&done), A, &op("taken_1")), Err(Fail::field(codes::HANDLE_TAKEN, 2)));
        assert_eq!(run_native(&mut Overlay::new(&done), A, &op("held_1")), Err(Fail::field(codes::HANDLE_RESERVED, 2)));
    }

    #[test]
    fn a_cluster_binds_anchor_first_then_ascending() {
        let (mut s, lists) = world(&[A, B, C]);
        let asset = ids::asset_fake6529();
        for (w, amt) in [(A, 5u128), (C, 7)] {
            typed::put(
                &mut s,
                &keys::balance(HolderKind::Address, &address_word(&w), &asset),
                &Balance { amount: amt },
            )
            .unwrap();
        }
        let mut o = Overlay::new(&s);
        // Signed by B: B is the anchor, then A and C.
        // 3,000 per wallet after the first, and each wallet's
        // AwardDelivery read (1.13).
        assert_eq!(run(&mut o, &lists, B, &op("gina_7")), Ok(2 * 3_000 + 3 * (READ + INCIDENT_MOVE)));
        let p = new_p();
        let pr = typed::get::<Principal, _>(&o, &keys::principal(&p)).unwrap();
        assert_eq!((pr.kind, pr.status, pr.anchor, pr.handle.as_str(), pr.wallets), (1, 1, B, "gina_7", 3));
        // CHAIN-SPEC 5.5: boundCycle 0, so each is senior from the start,
        // and BoundAt in binding order.
        assert_eq!(binding(&o, &B), AddressBinding { principal_id: p, via: 1, cid: CID, bound_cycle: 0, index: 0 });
        assert_eq!(binding(&o, &A), AddressBinding { principal_id: p, via: 2, cid: CID, bound_cycle: 0, index: 1 });
        assert_eq!(binding(&o, &C).index, 2);
        for (n, w) in [(1, B), (2, A), (3, C)] {
            let at = typed::get::<BoundAt, _>(&o, &keys::bound_at(&p, n as u8 - 1)).unwrap();
            assert_eq!(at.address, w);
            assert_eq!(numbers::number_of(&o, numbers::kind::BOUND_ADDRESS, &p, &address_word(&w)), Ok(Some(n)));
            assert!(records::exists(&o, &keys::principal_address(&p, &w)).unwrap());
            // The handler proves no wallet; the envelope proves
            // the signer's.
            assert!(!records::exists(&o, &keys::receivable(&w)).unwrap());
        }
        assert_eq!(numbers::number_of(&o, numbers::kind::PRINCIPAL, &ZERO32, &p), Ok(Some(1)));
        let bal = |k: Vec<u8>| typed::get::<Balance, _>(&o, &k).unwrap().amount;
        assert_eq!(bal(keys::balance(HolderKind::Principal, &p, &asset)), 12);
        assert_eq!(bal(keys::balance(HolderKind::Address, &address_word(&A), &asset)), 0);
        let h = typed::get::<Handle, _>(&o, &keys::handle("gina_7")).unwrap();
        assert_eq!(h, Handle { principal_id: p, status: 1, since: BLOCK.time_ms, reserved_until: 0 });
    }

    #[test]
    fn a_wallet_without_a_leaf_is_its_own_cluster() {
        let (s, lists) = world(&[A, B]);
        let mut o = Overlay::new(&s);
        // Its one AwardDelivery read (1.13) and incident move (5.7).
        assert_eq!(run(&mut o, &lists, C, &op("")), Ok(READ + INCIDENT_MOVE));
        let want = AddressBinding { principal_id: new_p(), via: 1, cid: ZERO32, bound_cycle: 0, index: 0 };
        assert_eq!(binding(&o, &C), want);
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&new_p())).unwrap().wallets, 1);
        assert!(!records::exists(&o, &keys::address_binding(&A)).unwrap());
    }

    #[test]
    fn the_limit_cuts_the_cluster() {
        let (s, lists) = world(&[A, B, C]);
        let mut o = Overlay::new(&s);
        let h = chain_tx::header::TxHeader { key_type: 1, key_id: address_word(&C), ..Default::default() };
        let signer = Signer::PreIdentity { address: C };
        let p = Params::new(chain_tx::rules::Rules {
            max_wallets_per_identity: 2,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        });
        let m = crate::meter::Meter::unlimited();
        let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &signer, &p) };
        assert_eq!(create(&mut o, &c, &op("")), Ok(()));
        assert_eq!(m.op_work(), 3_000 + 2 * (READ + INCIDENT_MOVE));
        assert!(records::exists(&o, &keys::address_binding(&A)).unwrap());
        assert!(!records::exists(&o, &keys::address_binding(&B)).unwrap(), "C, then A: B is past the limit");
    }

    #[test]
    fn checks_in_order() {
        // 0: no day applied: 0x210A (the ruling of 2026-11-08).
        let mut empty = State::new();
        let none = HeldLists::new();
        assert_eq!(run(&mut empty, &none, A, &op("")), Err(Fail::field(0x210A, 0)));
        assert_eq!(TDH_NOT_APPLIED, 0x210A);
        let (mut s, lists) = world(&[A, B]);
        // The principal exists already: no check covers it, and the block
        // stops (Ruling (spec lane, 2026-11-09)).
        let mut o = Overlay::new(&s);
        typed::put(&mut o, &keys::principal(&new_p()), &Principal { status: 1, ..Principal::default() }).unwrap();
        assert!(matches!(run(&mut o, &lists, A, &op("")), Err(Fail::Stop(ExecError::Invariant(_)))));
        // 0x210A comes first: with no day applied, even an existing
        // principal is 0x210A.
        let mut bare = State::new();
        typed::put(&mut bare, &keys::principal(&new_p()), &Principal { status: 1, ..Principal::default() }).unwrap();
        assert_eq!(run(&mut bare, &none, A, &op("")), Err(Fail::field(0x210A, 0)));
        // 1: a bound; 2: its cluster peer bound.
        let other = AddressBinding { principal_id: [9; 32], via: 1, ..Default::default() };
        let mut o = Overlay::new(&s);
        typed::put(&mut o, &keys::address_binding(&A), &other).unwrap();
        assert_eq!(run(&mut o, &lists, A, &op("")), Err(Fail::field(codes::ADDRESS_BOUND, 0)));
        assert_eq!(run(&mut o, &lists, B, &op("")), Err(Fail::field(codes::CLUSTER_BOUND, 0)));
        // 6: CLAIMED, RESERVED past tau, RESERVED until tau.
        let claimed = Handle { principal_id: [9; 32], status: 1, since: 1, reserved_until: 0 };
        typed::put(&mut s, &keys::handle("bob_2"), &claimed).unwrap();
        let reserved = |u| Handle { principal_id: ZERO32, status: 2, since: 1, reserved_until: u };
        typed::put(&mut s, &keys::handle("dave_4"), &reserved(BLOCK.time_ms + 1)).unwrap();
        typed::put(&mut s, &keys::handle("erin_5"), &reserved(BLOCK.time_ms)).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &lists, A, &op("bob_2")), Err(Fail::field(codes::HANDLE_TAKEN, 2)));
        assert_eq!(run(&mut o, &lists, A, &op("dave_4")), Err(Fail::field(codes::HANDLE_RESERVED, 2)));
        assert!(o.diff().is_empty(), "failed checks write nothing");
        assert_eq!(run(&mut o, &lists, A, &op("erin_5")), Ok(3_000 + 2 * (READ + INCIDENT_MOVE)));
    }

    #[test]
    fn adopting_a_legacy_profile() {
        let (mut s, lists) = world(&[A, B]);
        let uuid = [0x11; 16];
        let res =
            Reservation { handle: "erin_5".into(), wallets: vec![B], cid: ZERO32, reserved_until: BLOCK.time_ms + 1 };
        let lk = keys::legacy_id(LegacyId::PROFILE, &uuid);
        typed::put(&mut s, &lk, &LegacyId { object_id: ZERO32, reservation: Some(res.clone()) }).unwrap();
        let reserved = Handle { principal_id: ZERO32, status: 2, since: 1, reserved_until: res.reserved_until };
        typed::put(&mut s, &keys::handle("erin_5"), &reserved).unwrap();
        let adopt = IdentityCreate { legacy_id: uuid, handle: String::new(), profile_doc_cid: vec![] };
        // Signed by A: B, its cluster peer, is a profile wallet.
        let mut o = Overlay::new(&s);
        run(&mut o, &lists, A, &adopt).unwrap();
        let p = new_p();
        assert_eq!(typed::get::<LegacyId, _>(&o, &lk).unwrap(), LegacyId { object_id: p, reservation: None });
        assert_eq!(typed::get::<Handle, _>(&o, &keys::handle("erin_5")).unwrap().principal_id, p);
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&p)).unwrap().handle, "erin_5");
        // 3: unknown, or adopted already; 4: no profile wallet; 5: ended.
        let mut o = Overlay::new(&s);
        let unknown = IdentityCreate { legacy_id: [0x12; 16], ..adopt.clone() };
        assert_eq!(run(&mut o, &lists, A, &unknown), Err(Fail::field(codes::LEGACY_UNKNOWN, 1)));
        assert_eq!(run(&mut o, &lists, C, &adopt), Err(Fail::field(codes::LEGACY_SIGNER, 1)));
        let ended = Reservation { reserved_until: BLOCK.time_ms, ..res };
        typed::put(&mut o, &lk, &LegacyId { object_id: ZERO32, reservation: Some(ended) }).unwrap();
        assert_eq!(run(&mut o, &lists, A, &adopt), Err(Fail::field(codes::LEGACY_EXPIRED, 1)));
        typed::put(&mut o, &lk, &LegacyId { object_id: [3; 32], reservation: None }).unwrap();
        assert_eq!(run(&mut o, &lists, A, &adopt), Err(Fail::field(codes::LEGACY_UNKNOWN, 1)));
    }

    #[test]
    fn a_profile_document_comes_with_it() {
        let (s, lists) = world(&[A]);
        let mut o = Overlay::new(&s);
        let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat();
        let with = IdentityCreate { profile_doc_cid: cid.clone(), ..op("") };
        run(&mut o, &lists, A, &with).unwrap();
        let pr = typed::get::<Profile, _>(&o, &keys::profile(&new_p())).unwrap();
        assert_eq!(pr, Profile { version: 1, doc_cid: cid, updated_height: BLOCK.height });
    }
}
