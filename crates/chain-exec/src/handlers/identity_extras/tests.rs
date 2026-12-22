//! The identity extras' handlers: each success with its effects, and each
//! refusal with its code and detail, in order, writing nothing.

use super::*;
use crate::handlers::testkit::*;
use crate::meter::Meter;
use crate::params::Params;
use crate::typed::{AddressBinding, Balance, HandleClaimAt, HandleTakeBack, LeftAt, MembershipLog, Meta};
use chain_state::keys::HolderKind;
use chain_state::{Overlay, State, StateView};
use chain_tx::hash::address_word;
use chain_tx::header::TxHeader;
use chain_tx::ops::{HandleClaim, Op, SCOPE_ADDRESS};
use chain_tx::rules::Rules;

/// The pTDH row's rule set, row 8's handle limits in it, with the
/// family's `open` over its definition (`identity_extras::test_definition`).
fn params() -> Params {
    let mut r = Rules::ptdh_preview([0; 32]);
    r.define(&chain_tx::identity_extras::test_definition());
    assert!(r.runs(chain_tx::ops::code::IDENTITY_EXIT, 1) && r.ptdh() && r.handle_limits());
    Params::new(r)
}

/// The family's `open` over P65's own rule set, pTDH over row 7 with no
/// handle limits (`Rules::ptdh_over_row_7`), as the vectors run it: for an
/// ordinary claim, which under the limits meets rule version 8's TDH bar,
/// and the testkit's TDH lists are empty.
fn params_no_limits() -> Params {
    let r = chain_tx::identity_extras::reference_rules([0; 32]);
    assert!(r.identity_extras && r.ptdh() && !r.handle_limits());
    Params::new(r)
}

/// Runs `f` with a meter that counts, returning its opWork.
fn metered(
    f: impl FnOnce(&Cx<'_>) -> Result<(), Fail>,
    h: &TxHeader,
    signer: &Signer,
    p: &Params,
) -> Result<u64, Fail> {
    let m = Meter::unlimited();
    f(&Cx { meter: &m, ..cx(h, signer, p) }).map(|()| m.op_work())
}

mod handle_release {
    use super::*;

    fn op(current: &str) -> HandleRelease {
        HandleRelease { expected_current: current.into() }
    }

    fn handle_of<V: StateView>(v: &V, h: &str) -> Handle {
        typed::get::<Handle, _>(v, &keys::handle(h)).unwrap()
    }

    /// `HandleTakeBack[p]`'s handle, empty when absent.
    fn take_back_of<V: StateView>(v: &V, p: &B32) -> String {
        typed::get::<HandleTakeBack, _>(v, &keys::handle_take_back(p)).unwrap().handle
    }

    #[test]
    fn a_release_reserves_the_handle_for_the_cooldown() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        assert_eq!(p.handle_cooldown_ms, 2_592_000_000, "row 6's 30 days");
        let mut o = Overlay::new(&s);
        release(&mut o, &cx(&h, &w, &p), &op("alice_1")).unwrap();
        let tau = BLOCK.time_ms;
        let until = tau + p.handle_cooldown_ms;
        // E7: held for the releasing identity.
        assert_eq!(
            handle_of(&o, "alice_1"),
            Handle { principal_id: P, status: Handle::RESERVED, since: tau, reserved_until: until }
        );
        // E15: the one name P may take back.
        assert_eq!(take_back_of(&o, &P), "alice_1");
        let pr = typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap();
        assert_eq!(pr, Principal { handle: String::new(), ..principal() }, "the handle alone changes");
        // HANDLE_COOLDOWN_END at reservedUntil, objectRef zero, data the
        // handle.
        assert_eq!(queue::head(&o, queue::EXPIRY).unwrap().pending, 1);
        let it = queue::item(&o, queue::EXPIRY, until / queue::BUCKET_MS, 0).unwrap();
        assert_eq!(it, items::cooldown_end("alice_1", until));
        assert_eq!((it.kind, it.object_ref, it.data.as_slice()), (0x0F32, ZERO32, &b"alice_1"[..]));
        // No money moves: no Balance record is written.
        for (k, _) in o.diff().iter() {
            assert_ne!(keys::family_of(k), Some(keys::family::BALANCE), "a balance moved");
        }
    }

    /// Q, a second identity with its bound wallet, for a stranger's claim.
    const Q: B32 = [0xb2; 32];
    const QADDR: [u8; 20] = [0xb2; 20];

    /// The testkit's world after P released "alice_1", with Q beside it.
    fn released() -> State {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&Q), &Principal { handle: String::new(), ..principal() }).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        release(&mut o, &cx(&h, &w, &p), &op("alice_1")).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        s
    }

    fn claim_by(s: &State, who: B32, a: [u8; 20], at: u64, p: &Params) -> (Result<(), Fail>, State) {
        let h = TxHeader { principal: who, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
        let w = Signer::Wallet { address: a };
        let block = crate::params::Block { height: 11, time_ms: at };
        let body = HandleClaim { handle: "alice_1".into(), expected_current: String::new() };
        let mut o = Overlay::new(s);
        let r = crate::handlers::handle::claim(&mut o, &Cx { block: &block, ..cx(&h, &w, p) }, &body);
        let diff = o.into_diff();
        let mut after = s.fork();
        after.apply(&diff).unwrap();
        (r, after)
    }

    /// E7: the releasing identity takes its handle back during the
    /// cooldown, one bound wallet signing as for any HANDLE_CLAIM; the
    /// queued item then finds it CLAIMED and does nothing.
    #[test]
    fn the_releaser_takes_it_back_during_the_cooldown() {
        let s = released();
        let p = params();
        let tau = BLOCK.time_ms;
        let (r, after) = claim_by(&s, P, ADDR, tau + 1, &p);
        assert_eq!(r, Ok(()));
        let claimed = Handle { principal_id: P, status: Handle::CLAIMED, since: tau + 1, reserved_until: 0 };
        assert_eq!(handle_of(&after, "alice_1"), claimed);
        assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&P)).unwrap().handle, "alice_1");
        // E15: the take-back uses P's one right up.
        assert!(!chain_state::records::exists(&after, &keys::handle_take_back(&P)).unwrap());
        // The item at reservedUntil leaves the claimed handle alone.
        let until = tau + p.handle_cooldown_ms;
        let mut o = Overlay::new(&after);
        let cur = chain_tx::ids::asset_fake6529();
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, true).unwrap();
        assert!(o.diff().is_empty(), "the take-back's handle stays");
        // A second release finds the handle again; the first one's item
        // does not delete the new reservation, which ends later.
        let mut s2 = after.fork();
        let (h, w) = (wallet_header(), wallet());
        let later = crate::params::Block { height: 12, time_ms: tau + 2 };
        let mut o = Overlay::new(&after);
        release(&mut o, &Cx { block: &later, ..cx(&h, &w, &p) }, &op("alice_1")).unwrap();
        let diff = o.into_diff();
        s2.apply(&diff).unwrap();
        let mut o = Overlay::new(&s2);
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, true).unwrap();
        assert!(o.diff().is_empty(), "not this reservation's item");
    }

    /// E7: anyone else is refused 0x2104 until reservedUntil, and anyone
    /// claims it from then on; the item deletes it when no one has.
    #[test]
    fn a_stranger_waits_out_the_cooldown() {
        let s = released();
        let p = params_no_limits();
        let until = BLOCK.time_ms + p.handle_cooldown_ms;
        assert_eq!(claim_by(&s, Q, QADDR, until - 1, &p).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        let (r, after) = claim_by(&s, Q, QADDR, until, &p);
        assert_eq!(r, Ok(()));
        assert_eq!(handle_of(&after, "alice_1").principal_id, Q);
        // The releaser at reservedUntil, as anyone.
        assert_eq!(claim_by(&s, P, ADDR, until, &p).0, Ok(()));
        // Unclaimed, the item deletes it, its holder P, and P's right to it
        // (E15).
        let mut o = Overlay::new(&s);
        let cur = chain_tx::ids::asset_fake6529();
        assert_eq!(take_back_of(&s, &P), "alice_1");
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, true).unwrap();
        assert!(!chain_state::records::exists(&o, &keys::handle("alice_1")).unwrap());
        assert!(!chain_state::records::exists(&o, &keys::handle_take_back(&P)).unwrap());
        // A second release finds no handle.
        let (h, w) = (wallet_header(), wallet());
        let again = release(&mut Overlay::new(&s), &cx(&h, &w, &p), &op("alice_1"));
        assert_eq!(again, Err(Fail::field(codes::STALE_VERSION, 1)));
    }

    /// The queue lags: P's reservation of "alice_1" ends, Q claims the name
    /// before the cooldown item runs, and the item then finds it CLAIMED and
    /// leaves it, and P's HandleTakeBack, in place. That record is not live
    /// (the handle is Q's), so it takes nothing back, and P's next release
    /// replaces it.
    #[test]
    fn a_lagging_cooldown_item_leaves_a_dead_take_back_the_next_release_replaces() {
        let s = released();
        let p = params_no_limits();
        let until = BLOCK.time_ms + p.handle_cooldown_ms;
        let (r, mut after) = claim_by(&s, Q, QADDR, until, &p);
        assert_eq!(r, Ok(()));
        let cur = chain_tx::ids::asset_fake6529();
        let mut o = Overlay::new(&after);
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until + 1, &cur, true).unwrap();
        assert!(o.diff().is_empty(), "Q's handle and P's record stay");
        assert_eq!(take_back_of(&after, &P), "alice_1");
        assert_eq!(handle_of(&after, "alice_1").principal_id, Q);
        assert_eq!(take_back_live(&after, &P, until + 1), Ok(false), "not live: the name is Q's");
        // P, now named "alice_2", releases it: the record names "alice_2",
        // held for P.
        typed::put(&mut after, &keys::principal(&P), &Principal { handle: "alice_2".into(), ..principal() }).unwrap();
        let mine = Handle { principal_id: P, status: Handle::CLAIMED, since: until, reserved_until: 0 };
        typed::put(&mut after, &keys::handle("alice_2"), &mine).unwrap();
        let (h, w) = (wallet_header(), wallet());
        let later = crate::params::Block { height: 12, time_ms: until + 2 };
        let mut o = Overlay::new(&after);
        release(&mut o, &Cx { block: &later, ..cx(&h, &w, &p) }, &op("alice_2")).unwrap();
        assert_eq!(take_back_of(&o, &P), "alice_2");
        let held = Handle {
            principal_id: P,
            status: Handle::RESERVED,
            since: until + 2,
            reserved_until: until + 2 + p.handle_cooldown_ms,
        };
        assert_eq!(handle_of(&o, "alice_2"), held);
        assert_eq!(handle_of(&o, "alice_1").principal_id, Q, "Q's name untouched");
    }

    /// A rename's reservation under rule versions 6 and 7 holds for no
    /// one: its former owner waits it out like anyone (0x2104), and the
    /// item deletes it.
    #[test]
    fn a_renames_reservation_before_the_identity_extras_holds_for_no_one() {
        let row6 = Params::new(Rules::row6_preview([0; 32]));
        let row7 = Params::new(Rules::row7_preview([0; 32]));
        for (name, p) in [("row 6", row6), ("row 7", row7)] {
            let (s, until) = renamed(&p);
            let reserved =
                Handle { principal_id: ZERO32, status: Handle::RESERVED, since: BLOCK.time_ms, reserved_until: until };
            assert_eq!(handle_of(&s, "alice_1"), reserved, "{name}");
            // P claims its old name back before reservedUntil: refused.
            assert_eq!(claim_back(&s, until - 1, &p).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)), "{name}");
            let mut o = Overlay::new(&s);
            let cur = chain_tx::ids::asset_fake6529();
            items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, false).unwrap();
            assert!(!chain_state::records::exists(&o, &keys::handle("alice_1")).unwrap(), "{name}");
        }
    }

    /// E7 for a rename (the identity lead's design, confirmed 30 Nov):
    /// under the identity extras the old name is held for p, which takes
    /// it back during the cooldown as after a HANDLE_RELEASE; a stranger
    /// still waits (0x2104); the item then finds it CLAIMED and does
    /// nothing, or, when no one took it, deletes it whatever its holder.
    #[test]
    fn a_renames_reservation_is_held_for_the_identity() {
        let p = params_no_limits();
        let (s, until) = renamed(&p);
        let held = Handle { principal_id: P, status: Handle::RESERVED, since: BLOCK.time_ms, reserved_until: until };
        assert_eq!(handle_of(&s, "alice_1"), held);
        assert_eq!(take_back_of(&s, &P), "alice_1", "E15: the rename names it");
        assert_eq!(claim_by(&s, Q, QADDR, until - 1, &p).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        let (r, after) = claim_back(&s, until - 1, &p);
        assert_eq!(r, Ok(()));
        let back = Handle { principal_id: P, status: Handle::CLAIMED, since: until - 1, reserved_until: 0 };
        assert_eq!(handle_of(&after, "alice_1"), back);
        assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&P)).unwrap().handle, "alice_1");
        let cur = chain_tx::ids::asset_fake6529();
        let mut o = Overlay::new(&after);
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, true).unwrap();
        assert!(o.diff().is_empty(), "the taken-back name stays");
        let mut o = Overlay::new(&s);
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", until), until, &cur, true).unwrap();
        assert!(!chain_state::records::exists(&o, &keys::handle("alice_1")).unwrap(), "untaken, deleted");
    }

    /// E14 (the hoarding loop): the name a take-back gives up is released
    /// with holder zero, a public cooldown, never held for p again. After
    /// renaming "alice_1" to "alice_9" p takes "alice_1" back; it cannot
    /// then take "alice_9" back as well (0x2104), and no more can anyone
    /// else until reservedUntil, when anyone may claim it and the item
    /// deletes it if no one has. A rename and a HANDLE_RELEASE still hold
    /// the name for p (E7, the tests above).
    #[test]
    fn a_take_back_gives_up_its_name_to_everyone() {
        let p = params_no_limits();
        let (s, _) = renamed(&p);
        let at = BLOCK.time_ms + 5;
        let (r, after) = claim_back(&s, at, &p);
        assert_eq!(r, Ok(()));
        let until = at + p.handle_cooldown_ms;
        let public = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: at, reserved_until: until };
        assert_eq!(handle_of(&after, "alice_9"), public);
        // The loop refused: p's claim of "alice_9" back, its handle now
        // "alice_1".
        let back_again = |s: &State, t: u64, p: &Params| {
            let (h, w) = (wallet_header(), wallet());
            let block = crate::params::Block { height: 12, time_ms: t };
            let body = HandleClaim { handle: "alice_9".into(), expected_current: "alice_1".into() };
            crate::handlers::handle::claim(&mut Overlay::new(s), &Cx { block: &block, ..cx(&h, &w, p) }, &body)
        };
        assert_eq!(back_again(&after, at + 1, &p), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        assert_eq!(back_again(&after, until - 1, &p), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        // Under row 8's handle limits too, at check 2, before them.
        assert_eq!(back_again(&after, at + 1, &params()), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        // Anyone else waits it out as well.
        let claim_9 = |who: B32, a: [u8; 20], t: u64| {
            let h = TxHeader { principal: who, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
            let w = Signer::Wallet { address: a };
            let block = crate::params::Block { height: 12, time_ms: t };
            let body = HandleClaim { handle: "alice_9".into(), expected_current: String::new() };
            crate::handlers::handle::claim(&mut Overlay::new(&after), &Cx { block: &block, ..cx(&h, &w, &p) }, &body)
        };
        assert_eq!(claim_9(Q, QADDR, until - 1), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        assert_eq!(claim_9(Q, QADDR, until), Ok(()));
        // Unclaimed, its own item deletes it; the rename's item, due
        // earlier, finds a later reservation and leaves it.
        let cur = chain_tx::ids::asset_fake6529();
        let mut o = Overlay::new(&after);
        items::run_item_with(&mut o, &items::cooldown_end("alice_9", until), until, &cur, true).unwrap();
        assert!(!chain_state::records::exists(&o, &keys::handle("alice_9")).unwrap());
        let mut o = Overlay::new(&after);
        let first = BLOCK.time_ms + p.handle_cooldown_ms;
        items::run_item_with(&mut o, &items::cooldown_end("alice_1", first), first, &cur, true).unwrap();
        assert!(o.diff().is_empty(), "the taken-back name stays");
    }

    /// P's HANDLE_RELEASE of `current` at `at` under `p`, applied.
    fn released_at(s: &State, current: &str, at: u64, p: &Params) -> State {
        let (h, w) = (wallet_header(), wallet());
        let block = crate::params::Block { height: 11, time_ms: at };
        let mut o = Overlay::new(s);
        release(&mut o, &Cx { block: &block, ..cx(&h, &w, p) }, &op(current)).unwrap();
        let diff = o.into_diff();
        let mut after = s.fork();
        after.apply(&diff).unwrap();
        after
    }

    /// P's HANDLE_CLAIM of `handle` from `current` at `at` under `p`.
    fn claimed_at(s: &State, handle: &str, current: &str, at: u64, p: &Params) -> (Result<(), Fail>, State) {
        let (h, w) = (wallet_header(), wallet());
        let block = crate::params::Block { height: 11, time_ms: at };
        let body = HandleClaim { handle: handle.into(), expected_current: current.into() };
        let mut o = Overlay::new(s);
        let r = crate::handlers::handle::claim(&mut o, &Cx { block: &block, ..cx(&h, &w, p) }, &body);
        let diff = o.into_diff();
        let mut after = s.fork();
        after.apply(&diff).unwrap();
        (r, after)
    }

    /// E15 (the release loop): P releases "alice_1", claims "alice_7" and
    /// releases it while its record for "alice_1" is live: "alice_7" goes
    /// to the public cooldown and the record stays. P takes "alice_1" back;
    /// "alice_7" is no one's to take back (0x2104), and anyone claims it
    /// once its cooldown ends.
    #[test]
    fn the_release_loop_gains_nothing() {
        let p = params_no_limits();
        let t = BLOCK.time_ms;
        let mut s = state();
        typed::put(&mut s, &keys::principal(&Q), &Principal { handle: String::new(), ..principal() }).unwrap();
        let one = released_at(&s, "alice_1", t, &p);
        assert_eq!(take_back_of(&one, &P), "alice_1");
        assert_eq!(handle_of(&one, "alice_1").principal_id, P);
        let (r, two) = claimed_at(&one, "alice_7", "", t + 1, &p);
        assert_eq!(r, Ok(()));
        assert_eq!(take_back_of(&two, &P), "alice_1", "a first claim leaves the record");
        let three = released_at(&two, "alice_7", t + 2, &p);
        assert_eq!(take_back_of(&three, &P), "alice_1", "live, so it stays");
        assert_eq!(handle_of(&three, "alice_7").principal_id, ZERO32, "the public cooldown");
        // "alice_7" back: no one's, under the limits too.
        assert_eq!(claimed_at(&three, "alice_7", "", t + 3, &p).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        assert_eq!(claimed_at(&three, "alice_7", "", t + 3, &params()).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        // "alice_1" is P's: the take-back uses the record up.
        let (r, four) = claimed_at(&three, "alice_1", "", t + 3, &p);
        assert_eq!(r, Ok(()));
        assert!(!chain_state::records::exists(&four, &keys::handle_take_back(&P)).unwrap());
        // "alice_7" waits out its cooldown; its item deletes it.
        let until = t + 2 + p.handle_cooldown_ms;
        let claim_7 = |at: u64| {
            let h = TxHeader { principal: Q, key_type: 1, key_id: address_word(&QADDR), ..TxHeader::default() };
            let w = Signer::Wallet { address: QADDR };
            let block = crate::params::Block { height: 12, time_ms: at };
            let body = HandleClaim { handle: "alice_7".into(), expected_current: String::new() };
            crate::handlers::handle::claim(&mut Overlay::new(&four), &Cx { block: &block, ..cx(&h, &w, &p) }, &body)
        };
        assert_eq!(claim_7(until - 1), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        assert_eq!(claim_7(until), Ok(()));
        let cur = chain_tx::ids::asset_fake6529();
        let mut o = Overlay::new(&four);
        items::run_item_with(&mut o, &items::cooldown_end("alice_7", until), until, &cur, true).unwrap();
        assert!(!chain_state::records::exists(&o, &keys::handle("alice_7")).unwrap());
    }

    /// E15 against a thief with one wallet of P: a rename of "alice_1" to
    /// "alice_9", then a release of "alice_9" in the same block. The record
    /// names "alice_1" and is live at the release, so "alice_9" goes to the
    /// public cooldown and the owner takes "alice_1" back.
    #[test]
    fn a_thiefs_rename_and_release_leave_the_owner_its_name() {
        let p = params_no_limits();
        let t = BLOCK.time_ms;
        let (r, renamed) = claimed_at(&state(), "alice_9", "alice_1", t, &p);
        assert_eq!(r, Ok(()));
        assert_eq!(take_back_of(&renamed, &P), "alice_1");
        let released = released_at(&renamed, "alice_9", t, &p);
        assert_eq!(take_back_of(&released, &P), "alice_1", "the record stays");
        assert_eq!(handle_of(&released, "alice_9").principal_id, ZERO32);
        let (r, back) = claimed_at(&released, "alice_1", "", t + 1, &p);
        assert_eq!(r, Ok(()));
        assert_eq!(typed::get::<Principal, _>(&back, &keys::principal(&P)).unwrap().handle, "alice_1");
        // Once the record is no longer live (its name's cooldown over), a
        // release writes it again.
        let until = t + p.handle_cooldown_ms;
        let (r, later) = claimed_at(&released, "alice_8", "", until, &p);
        assert_eq!(r, Ok(()));
        let again = released_at(&later, "alice_8", until, &p);
        assert_eq!(take_back_of(&again, &P), "alice_8");
        assert_eq!(handle_of(&again, "alice_8").principal_id, P);
    }

    /// E15's prices: HANDLE_COOLDOWN_END costs one read more under the
    /// identity extras, 12,400 at rule version 6's 8,700, whatever the
    /// record; without them, as before.
    #[test]
    fn the_cooldown_item_reads_the_right() {
        let p = params();
        let s = released_at(&state(), "alice_1", BLOCK.time_ms, &p);
        let until = BLOCK.time_ms + p.handle_cooldown_ms;
        let after = (until / queue::BUCKET_MS + 1) * queue::BUCKET_MS;
        let block = crate::params::Block { height: 12, time_ms: after };
        let plain = Params::new(Rules::ptdh_preview([0; 32]));
        let mut work = Vec::new();
        for params in [&plain, &p] {
            let env = crate::params::Env { block, params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
            let mut o = Overlay::new(&s);
            work.push(items::run_queue(&mut o, &env, 1_024, u64::MAX).unwrap().work);
        }
        assert_eq!(work, [8_700, 12_400]);
    }

    /// The testkit's P renamed from "alice_1" to "alice_9" under `p`, with
    /// Q beside it; and the old name's reservedUntil.
    fn renamed(p: &Params) -> (State, u64) {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&Q), &Principal { handle: String::new(), ..principal() }).unwrap();
        let (h, w) = (wallet_header(), wallet());
        let rename = HandleClaim { handle: "alice_9".into(), expected_current: "alice_1".into() };
        let mut o = Overlay::new(&s);
        crate::handlers::handle::claim(&mut o, &cx(&h, &w, p), &rename).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        (s, BLOCK.time_ms + p.handle_cooldown_ms)
    }

    /// P claims "alice_1" back at `at`, its handle now "alice_9".
    fn claim_back(s: &State, at: u64, p: &Params) -> (Result<(), Fail>, State) {
        let (h, w) = (wallet_header(), wallet());
        let block = crate::params::Block { height: 11, time_ms: at };
        let body = HandleClaim { handle: "alice_1".into(), expected_current: "alice_9".into() };
        let mut o = Overlay::new(s);
        let r = crate::handlers::handle::claim(&mut o, &Cx { block: &block, ..cx(&h, &w, p) }, &body);
        let diff = o.into_diff();
        let mut after = s.fork();
        after.apply(&diff).unwrap();
        (r, after)
    }

    /// P's claim of `handle` at `at`, its handle "alice_1", with its
    /// opWork.
    fn claim_of(s: &State, handle: &str, at: u64, p: &Params) -> (Result<u64, Fail>, State) {
        let (h, w) = (wallet_header(), wallet());
        let block = crate::params::Block { height: 11, time_ms: at };
        let body = HandleClaim { handle: handle.into(), expected_current: "alice_1".into() };
        let m = Meter::unlimited();
        let mut o = Overlay::new(s);
        let r = crate::handlers::handle::claim(&mut o, &Cx { block: &block, meter: &m, ..cx(&h, &w, p) }, &body);
        let diff = o.into_diff();
        let mut after = s.fork();
        after.apply(&diff).unwrap();
        (r.map(|()| m.op_work()), after)
    }

    /// Under row 8's handle limits a take-back skips them (P61: "a
    /// take-back skips (a) to (c)"): a 4-byte name, in p's wait, with no
    /// TDH, it passes, charges no cap work and writes no HandleClaimAt. An
    /// ordinary claim still meets them, and so does p's own claim of the
    /// name once its reservation has ended.
    #[test]
    fn a_take_back_skips_the_handle_limits() {
        let p = params();
        let tau = BLOCK.time_ms;
        let until = tau + p.handle_cooldown_ms;
        let mut s = state();
        // "ally", p's before, held for p (E7); p claimed a moment ago.
        let held = Handle { principal_id: P, status: Handle::RESERVED, since: tau, reserved_until: until };
        typed::put(&mut s, &keys::handle("ally"), &held).unwrap();
        typed::put(&mut s, &keys::handle_take_back(&P), &HandleTakeBack { handle: "ally".into() }).unwrap();
        let last = HandleClaimAt { last_claim_ms: tau };
        typed::put(&mut s, &keys::handle_claim_at(&P), &last).unwrap();
        let (r, after) = claim_of(&s, "ally", tau + 1, &p);
        assert_eq!(r, Ok(0), "no limit read, no cap work");
        let claimed = Handle { principal_id: P, status: Handle::CLAIMED, since: tau + 1, reserved_until: 0 };
        assert_eq!(handle_of(&after, "ally"), claimed);
        assert_eq!(typed::get::<HandleClaimAt, _>(&after, &keys::handle_claim_at(&P)).unwrap(), last);
        // E14: the name it gives up cools down for anyone.
        let given_up = Handle {
            principal_id: ZERO32,
            status: Handle::RESERVED,
            since: tau + 1,
            reserved_until: tau + 1 + p.handle_cooldown_ms,
        };
        assert_eq!(handle_of(&after, "alice_1"), given_up);
        // An ordinary rename in the wait: (b), 0x2131.
        assert_eq!(claim_of(&s, "zed_9", tau + 1, &p).0, Err(Fail::field(codes::HANDLE_CLAIM_WAIT, 0)));
        // Out of the wait, with no TDH: (c), 0x2132.
        let mut fresh = s.fork();
        fresh.delete(&keys::handle_claim_at(&P)).unwrap();
        assert_eq!(claim_of(&fresh, "zed_9", tau + 1, &p).0, Err(Fail::field(codes::HANDLE_TDH_LOW, 0)));
        // At reservedUntil the name is no longer p's to take back: (a).
        assert_eq!(claim_of(&fresh, "ally", until, &p).0, Err(Fail::field(codes::HANDLE_TOO_SHORT, 1)));
    }

    /// Without the identity extras' rules (row 8's handle limits alone) a
    /// RESERVED name is no one's before its reservedUntil, whatever its
    /// record's holder: 0x2104, as P40's check 2 gives it.
    #[test]
    fn before_the_identity_extras_a_reservation_is_no_ones() {
        let p = Params::new(Rules::handles_preview([0; 32]));
        assert!(p.handle_limits() && !p.identity_extras);
        let tau = BLOCK.time_ms;
        let mut s = state();
        let held = Handle { principal_id: P, status: Handle::RESERVED, since: tau, reserved_until: tau + 10 };
        typed::put(&mut s, &keys::handle("alice_2"), &held).unwrap();
        typed::put(&mut s, &keys::handle_take_back(&P), &HandleTakeBack { handle: "alice_2".into() }).unwrap();
        assert_eq!(claim_of(&s, "alice_2", tau + 1, &p).0, Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        let o = HandleClaim { handle: "alice_2".into(), expected_current: "alice_1".into() };
        let checked = crate::handlers::handle::claim_checks_at(&s, &p, &P, &o, tau + 1);
        assert_eq!(checked.map(|(_, back)| back), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        let extras = params();
        let checked = crate::handlers::handle::claim_checks_at(&s, &extras, &P, &o, tau + 1);
        assert_eq!(checked.map(|(_, back)| back), Ok(true));
    }

    #[test]
    fn refusals_write_nothing() {
        let mut s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let c = cx(&h, &w, &p);
        let mut o = Overlay::new(&s);
        // 1. Another handle than p's: 0x1001, field 1.
        assert_eq!(release(&mut o, &c, &op("bob_2")), Err(Fail::field(codes::STALE_VERSION, 1)));
        assert!(o.diff().is_empty());
        // An identity with no handle fails check 1 for any handle.
        typed::put(&mut s, &keys::principal(&P), &Principal { handle: String::new(), ..principal() }).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(release(&mut o, &c, &op("alice_1")), Err(Fail::field(codes::STALE_VERSION, 1)));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn a_cooldown_past_the_last_millisecond_fails() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let late = crate::params::Block { height: 1, time_ms: u64::MAX - 1 };
        let c = Cx { block: &late, ..cx(&h, &w, &p) };
        let mut o = Overlay::new(&s);
        assert_eq!(release(&mut o, &c, &op("alice_1")), Err(Fail::field(codes::ARITHMETIC, 0)));
    }
}

mod identity_exit {
    use super::*;

    const W2: [u8; 20] = [0x02; 20];
    const W3: [u8; 20] = [0x03; 20];
    const LONE: [u8; 20] = [0x44; 20];
    const Q: B32 = [0xb2; 32];
    const QADDR: [u8; 20] = [0x0b; 20];

    /// P with ADDR (the anchor), W2 and W3 bound; Q with QADDR; day 9.
    fn world() -> State {
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: ADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for w in [ADDR, W2, W3] {
            membership::bind(&mut s, &P, &w, membership::VIA_JOINED, 0, 1, false).unwrap();
        }
        let q = Principal { kind: 1, status: 1, anchor: QADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&Q), &q).unwrap();
        membership::bind(&mut s, &Q, &QADDR, membership::VIA_JOINED, 0, 1, false).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        s
    }

    /// Wallet `a` signs with principal zero.
    fn by(a: &[u8; 20]) -> (TxHeader, Signer) {
        (
            TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(a), ..TxHeader::default() },
            Signer::PreIdentity { address: *a },
        )
    }

    fn run(s: &mut dyn StateWrite, a: &[u8; 20], from: B32, p: &Params) -> Result<u64, Fail> {
        let (h, signer) = by(a);
        metered(|c| exit(s, c, &IdentityExit { from }), &h, &signer, p)
    }

    fn binding(v: &dyn StateView, w: &[u8; 20]) -> Option<AddressBinding> {
        crate::bindings::binding_of(v, w).unwrap()
    }

    #[test]
    fn a_wallet_leaves_and_moves_no_money() {
        let p = params();
        let mut s = world();
        let asset = chain_tx::ids::asset_fake6529();
        let bal = keys::balance(HolderKind::Address, &address_word(&W2), &asset);
        typed::put(&mut s, &bal, &Balance { amount: 40 }).unwrap();
        let before = membership::log(&s).unwrap();
        let mut o = Overlay::new(&s);
        // Not the anchor: no move; the pTDH row's mask read, P's summary
        // absent; under identity policies (row 9) P's AccountPolicy read,
        // absent, as IDENTITY_REMOVE's handler reads it; and under the
        // validator seat (row 12) P's ValidatorSeat read at the read price
        // (`work::SEAT_UNBIND_READS`), as IDENTITY_REMOVE's handler charges it.
        let policy = if p.identity_policies() { p.prices().absent() } else { 0 };
        let seat = if p.rules.validator_seat() { chain_tx::work::SEAT_UNBIND_READS * p.prices().read() } else { 0 };
        assert_eq!(run(&mut o, &W2, P, &p), Ok(p.prices().absent() + policy + seat));
        assert_eq!(binding(&o, &W2), None);
        assert_eq!(membership::left(&o, &W2), Ok(Some(LeftAt { left_ms: BLOCK.time_ms, from: P })));
        let pr = membership::principal(&o, &P).unwrap();
        assert_eq!((pr.anchor, pr.wallets), (ADDR, 2));
        assert_eq!(membership::log(&o).unwrap(), before.append(MembershipLog::UNBIND, &P, &W2).unwrap());
        assert_eq!(typed::get::<Balance, _>(&o, &bal).unwrap().amount, 40, "the address account stays its own");
        // The rejoin wait starts: W2 waits to join another identity, not P.
        let wait = p.rejoin_wait_ms;
        assert!(membership::rejoin_waits(&o, &W2, Some(&Q), BLOCK.time_ms + wait - 1, wait).unwrap());
        assert!(!membership::rejoin_waits(&o, &W2, Some(&Q), BLOCK.time_ms + wait, wait).unwrap());
        assert!(!membership::rejoin_waits(&o, &W2, Some(&P), BLOCK.time_ms, wait).unwrap());
    }

    #[test]
    fn a_wallet_an_account_member_names_cannot_exit() {
        // Check 3 finds a member by its id, whatever its kind: should a
        // later rule version let an identity's policy name a wallet as an
        // ACCOUNT (kind 2) or a HELPER_ACCOUNT (kind 4) member, that wallet
        // cannot leave alone either. The record is written as stored, past
        // step 6's kinds.
        use crate::typed::AccountPolicy;
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode, MEMBER_ACCOUNT, MEMBER_HELPER_ACCOUNT};
        let p = params();
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER)));
        let members = vec![
            PolicyMember { kind: 1, id: address_word(&ADDR) },
            PolicyMember { kind: MEMBER_ACCOUNT, id: address_word(&W2) },
            PolicyMember { kind: MEMBER_HELPER_ACCOUNT, id: address_word(&W3) },
        ];
        let only = || vec![PolicyNode::new(1, vec![], vec![0])];
        let rec = AccountPolicy {
            policy: Policy::from_rules(members, vec![(1, only()), (2, only())]),
            pending: None,
            seq: 1,
        };
        let mut s = world();
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        for w in [W2, W3] {
            let mut o = Overlay::new(&s);
            assert_eq!(run(&mut o, &w, P, &p).map(|_| ()), refused);
            assert!(o.diff().is_empty());
        }
    }

    /// Under identity policies (row 9, P61 1.9; the leaving rule, D242): a
    /// wallet the identity's policy in force or its pending change lists as
    /// a member leaves only by an IDENTITY_REMOVE with principal P, which
    /// step 9 holds to the POLICY rule. An exit, principal zero, is held to
    /// no rule at step 9, so the handler refuses a listed wallet, 0x2212
    /// detail 0, writing nothing but charged its AccountPolicy read; a
    /// pending change due by the block is in force, so the policy it
    /// replaces lists no one; a wallet neither lists leaves alone. Without
    /// identity policies nothing changes.
    #[test]
    fn a_wallet_the_identitys_policy_names_cannot_exit() {
        use crate::typed::{AccountPolicy, PendingPolicy};
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let over = |xs: &[[u8; 20]]| {
            let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
            let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
            let any = PolicyNode::new(3, (0..xs.len() as u8).collect(), vec![]);
            let nodes: Vec<PolicyNode> = (0..xs.len() as u8).map(m).chain([any]).collect();
            Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
        };
        let p = params();
        assert!(p.identity_policies());
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER)));
        // In force: ADDR and W2 named, W3 not.
        let mut s = world();
        let rec = AccountPolicy { policy: over(&[ADDR, W2]), pending: None, seq: 1 };
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &W2, P, &p).map(|_| ()), refused);
        assert!(o.diff().is_empty(), "a refusal writes nothing");
        // Charged its AccountPolicy read, 12 RU a byte, refused as it is.
        let read = chain_tx::work::policy_read(crate::tx::policy_read_bytes(&s, &P).unwrap().unwrap());
        let (h, w) = by(&W2);
        let m = Meter::unlimited();
        let r = exit(&mut Overlay::new(&s), &Cx { meter: &m, ..cx(&h, &w, &p) }, &IdentityExit { from: P });
        assert_eq!((r, m.op_work()), (Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER))), read));
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &W3, P, &p).map(|_| ()), Ok(()), "no rule names W3");
        assert_eq!(binding(&o, &W3), None);
        // Pending alone names W3.
        let mut s = world();
        let weaker =
            PendingPolicy { kind: PendingPolicy::WEAKENING, policy: over(&[ADDR, W3]), applies_at_ms: u64::MAX };
        let rec = AccountPolicy { policy: over(&[ADDR]), pending: Some(weaker), seq: 1 };
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        assert_eq!(run(&mut Overlay::new(&s), &W3, P, &p).map(|_| ()), refused);
        assert_eq!(run(&mut Overlay::new(&s), &W2, P, &p).map(|_| ()), Ok(()));
        // The same change due by the block: in force, so the policy it
        // replaced lists no one; W3 is still refused, W2 leaves.
        let mut s = world();
        let due = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: over(&[ADDR, W3]), applies_at_ms: 0 };
        let rec = AccountPolicy { policy: over(&[ADDR, W2]), pending: Some(due), seq: 1 };
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        assert_eq!(run(&mut Overlay::new(&s), &W3, P, &p).map(|_| ()), refused);
        assert_eq!(run(&mut Overlay::new(&s), &W2, P, &p).map(|_| ()), Ok(()), "only the replaced policy listed W2");
        // Without identity policies the policy is not read: W2 leaves.
        let plain = params_no_limits();
        assert!(!plain.identity_policies());
        let mut s = world();
        let rec = AccountPolicy { policy: over(&[ADDR, W2]), pending: None, seq: 1 };
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        assert_eq!(run(&mut Overlay::new(&s), &W2, P, &plain).map(|_| ()), Ok(()));
    }

    /// An exit from an identity at an address account whose key holds its
    /// wallet's own rules, under identity policies: from rule version 11
    /// (`fail_closed`) refused 0x0209 naming field 1, `from`, as the exit
    /// is signed at principal zero, charged its AccountPolicy read and
    /// writing nothing; below it check 3's read stops, as before. No
    /// Principal sits at an address word, so neither is reached.
    #[test]
    fn an_exit_from_an_address_account_with_a_wallets_rules_is_refused_from_rule_version_11() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::shared::{PolicyMember, PolicyNode};
        use chain_tx::wallet_rules::WalletPolicy;
        let x = [0x5d; 20];
        let pa = address_word(&x);
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: ADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&pa), &pr).unwrap();
        for w in [ADDR, W2] {
            membership::bind(&mut s, &pa, &w, membership::VIA_JOINED, 0, 1, false).unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&W3) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        wallet::put(&mut s, &x, &WalletRecord::first(wp), false).unwrap();
        // The family's rule set with failing closed and the strict record
        // reads off, as below rule version 11 (its own definition is the
        // table's newest row's).
        let ten = Params::new(Rules { fail_closed: false, wallet_record_strict: false, ..params().rules });
        assert!(ten.identity_policies() && !ten.rules.fail_closed());
        let eleven = Params::new(ten.rules.clone().with_fail_closed());
        let r = run(&mut Overlay::new(&s), &W2, pa, &ten);
        assert!(matches!(r, Err(Fail::Stop(_))), "below rule version 11, as before: {r:?}");
        let read = chain_tx::work::policy_read(crate::tx::policy_read_bytes(&s, &pa).unwrap().unwrap());
        let (h, w) = by(&W2);
        let m = Meter::unlimited();
        let mut o = Overlay::new(&s);
        let r = exit(&mut o, &Cx { meter: &m, ..cx(&h, &w, &eleven) }, &IdentityExit { from: pa });
        assert_eq!((r, m.op_work()), (Err(Fail::field(codes::PRINCIPAL_INACTIVE, 1)), read));
        assert!(o.diff().is_empty(), "a refusal writes nothing");
    }

    #[test]
    fn the_anchor_leaves_and_the_lowest_wallet_takes_it() {
        let p = params();
        let s = world();
        let mut o = Overlay::new(&s);
        // The mask read, and the two remaining BoundAt entries at the read
        // price, as IDENTITY_REMOVE meters them; under identity policies
        // P's AccountPolicy read, absent; under the validator seat (row 12)
        // P's ValidatorSeat read at the read price (`work::SEAT_UNBIND_READS`).
        let policy = if p.identity_policies() { p.prices().absent() } else { 0 };
        let seat = if p.rules.validator_seat() { chain_tx::work::SEAT_UNBIND_READS * p.prices().read() } else { 0 };
        assert_eq!(run(&mut o, &ADDR, P, &p), Ok(p.prices().absent() + 2 * p.prices().read() + policy + seat));
        let pr = membership::principal(&o, &P).unwrap();
        assert_eq!((pr.anchor, pr.wallets), (W2, 2), "W2 (0x02..) is the lowest left");
        assert_eq!(binding(&o, &ADDR), None);
    }

    #[test]
    fn refusals_in_order() {
        let p = params();
        let mut s = world();
        let fail = |s: &State, a: &[u8; 20], from: B32| {
            let mut o = Overlay::new(s);
            let r = run(&mut o, a, from, &p);
            assert!(o.diff().is_empty(), "a refusal writes nothing");
            r
        };
        // 1. A wallet bound to no identity, to another identity, or to P
        // but named for Q: 0x2111, field 1.
        let not_in = Err(Fail::field(codes::NOT_IN_IDENTITY, 1));
        assert_eq!(fail(&s, &LONE, P), not_in);
        assert_eq!(fail(&s, &QADDR, P), not_in);
        // An exit signed for one identity never takes the wallet out of
        // another; and 1 comes before 2, Q holding one wallet.
        assert_eq!(fail(&s, &W2, Q), not_in);
        // 2. Q's last wallet: 0x2110, detail 0.
        assert_eq!(fail(&s, &QADDR, Q), Err(Fail::field(codes::LAST_WALLET, 0)));
        // A second exit of the same wallet: unbound now, 0x2111.
        run(&mut s, &W3, P, &p).unwrap();
        assert_eq!(fail(&s, &W3, P), not_in);
        // Down to one wallet, P's last exit is refused too.
        run(&mut s, &W2, P, &p).unwrap();
        assert_eq!(fail(&s, &ADDR, P), Err(Fail::field(codes::LAST_WALLET, 0)));
    }

    #[test]
    fn only_an_address_account_reaches_it() {
        let (s, p) = (world(), params());
        let h = TxHeader { principal: P, key_type: 1, key_id: address_word(&W2), ..TxHeader::default() };
        for signer in [Signer::Wallet { address: W2 }, session(live_grant())] {
            let mut o = Overlay::new(&s);
            let r = exit(&mut o, &cx(&h, &signer, &p), &IdentityExit { from: P });
            assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))), "{signer:?}");
            assert!(o.diff().is_empty());
        }
    }

    /// The rule set at `version`, 18 or 19, as chain-exec's
    /// `tests/delegates_exit.rs` composes it: the champions' preview,
    /// co-signing, rule version 18's approvals with the gate set, and from
    /// rule version 19 contract wallets' delegates
    /// (`wallet_delegates::opened`). The champions' preview registers its
    /// keys at any rule version. The family's own (`params`) takes the
    /// first chain's table, which registers none past rule version 18, so
    /// identity policies would not run there.
    fn delegates_at(version: u32) -> Params {
        use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT};
        use chain_tx::{cosign, wallet_delegates as wd};
        let delegates = version >= wd::RULE_VERSION;
        let r = Rules::champions_preview(chain_tx::ids::NETWORK_ID_CHAIN_1);
        let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
        let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
        let r = if delegates { wd::opened(Rules { version: wd::RULE_VERSION, ..r }, APPROVALS_CONTRACT) } else { r };
        assert_eq!(r.version, version);
        assert!(r.identity_policies() && r.eth_approvals());
        assert!(r.runs(chain_tx::ops::code::IDENTITY_EXIT, 1));
        assert_eq!(r.wallet_delegates(), delegates);
        Params::new(r)
    }

    /// The policy over `xs`, each class ANY of them, as the leaving rule's
    /// test above builds it.
    fn any_of(xs: &[[u8; 20]]) -> chain_tx::shared::Policy {
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
        let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
        let any = PolicyNode::new(3, (0..xs.len() as u8).collect(), vec![]);
        let nodes: Vec<PolicyNode> = (0..xs.len() as u8).map(m).chain([any]).collect();
        Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
    }

    /// P61 "A contract wallet's delegate: rule version 19", "A contract
    /// wallet's own way out" (proposed): the spec's `exit` cases, from
    /// chain-tx's pinned copy of vectors-delegates.json, at the handler.
    /// W2 leaves P by an exit whose entry 0 is of the case's key type,
    /// under the case's rule version. P's policy in force is ANY over
    /// [ADDR, W2, W3], or over [ADDR, W3] where it does not list W2, and
    /// its pending change, not yet due, a WEAKENING over [ADDR, W2], or
    /// over [ADDR, W3]. A refusal is check 3's, 0x2212 detail 0, and
    /// writes nothing. An exit that runs leaves W2 unbound and the record
    /// as 1.9's unbinding rule leaves it: where the policy in force listed
    /// W2, ALL over ADDR and W3, `seq` + 1, the pending change deleted;
    /// where the pending change alone listed it, that change deleted; where
    /// neither did, the record as it was. Only a keyType-3 entry 0 from
    /// rule version 19 skips check 3 (`own_way_out`).
    #[test]
    fn the_spec_exit_cases() {
        use crate::typed::{AccountPolicy, PendingPolicy};
        use chain_tx::shared::{node, Policy, PolicyMember, PolicyNode};
        const FILE: &[u8] = include_bytes!("../../../../chain-tx/vectors/spec/vectors-delegates.json");
        let file: serde_json::Value = serde_json::from_slice(FILE).unwrap();
        let cases = file["exit"].as_array().expect("the exit group");
        let pending_over = |xs: &[[u8; 20]]| PendingPolicy {
            kind: PendingPolicy::WEAKENING,
            policy: any_of(xs),
            applies_at_ms: u64::MAX,
        };
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER)));
        // ALL over ADDR and W3, each a MEMBER node, as the rewrite leaves it.
        let all = || {
            let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
            vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])]
        };
        let rewritten = Policy::from_rules(
            [ADDR, W3].iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect(),
            vec![(1, all()), (2, all())],
        );
        let mut ran = 0;
        for c in cases {
            let case = c["case"].as_str().unwrap();
            let key_type = u8::try_from(c["keyType"].as_u64().unwrap()).unwrap();
            let version = u32::try_from(c["ruleVersion"].as_u64().unwrap()).unwrap();
            let in_force = c["policyInForceListsIt"].as_bool().unwrap();
            let pending = c["pendingChangeListsIt"].as_bool().unwrap();
            let p = delegates_at(version);
            assert_eq!(!own_way_out(&p.rules, key_type), c["check3Runs"].as_bool().unwrap(), "{case}");
            let policy = if in_force { any_of(&[ADDR, W2, W3]) } else { any_of(&[ADDR, W3]) };
            let waiting = if pending { pending_over(&[ADDR, W2]) } else { pending_over(&[ADDR, W3]) };
            let rec = AccountPolicy { policy, pending: Some(waiting), seq: 4 };
            let mut s = world();
            typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
            let h = TxHeader { principal: ZERO32, key_type, key_id: address_word(&W2), ..TxHeader::default() };
            let signer = Signer::PreIdentity { address: W2 };
            let mut o = Overlay::new(&s);
            let got = metered(|x| exit(&mut o, x, &IdentityExit { from: P }), &h, &signer, &p).map(|_| ());
            match c["code"].as_str().unwrap() {
                "0x2212" => {
                    assert_eq!(got, refused, "{case}");
                    assert!(o.diff().is_empty(), "{case}: a refusal writes nothing");
                    ran += 1;
                    continue;
                }
                "0x0000" => assert_eq!(got, Ok(()), "{case}"),
                other => panic!("{case}: an exit code this test doesn't know: {other}"),
            }
            assert_eq!(binding(&o, &W2), None, "{case}");
            assert_eq!(membership::left(&o, &W2), Ok(Some(LeftAt { left_ms: BLOCK.time_ms, from: P })), "{case}");
            let after = typed::get::<AccountPolicy, _>(&o, &keys::account_policy(&P)).unwrap();
            let unbinding = c["unbindingRule"].as_str();
            let want = match (in_force, pending) {
                (true, _) => AccountPolicy { policy: rewritten.clone(), pending: None, seq: 5 },
                (false, true) => AccountPolicy { pending: None, ..rec },
                (false, false) => rec,
            };
            assert_eq!(after, want, "{case}");
            // The file's words for the rule, beside what it did.
            match (in_force, pending) {
                (true, _) => assert!(unbinding.is_some_and(|u| u.contains("ALL over its members")), "{case}"),
                (false, true) => assert_eq!(unbinding, Some("the pending change is deleted"), "{case}"),
                (false, false) => assert_eq!(unbinding, None, "{case}"),
            }
            ran += 1;
        }
        assert_eq!(ran, cases.len());
        assert!(ran >= 11, "the pinned copy's 11 cases");
    }

    /// The exit's own way out leaves the last member's record deleted: W2,
    /// by its own approval from rule version 19, leaves an identity whose
    /// policy in force lists W2 alone beside wallets it does not list, and
    /// the record goes, as 1.9's unbinding rule deletes a policy with no
    /// member still bound. By its delegate (keyType 24) it is held.
    #[test]
    fn its_own_way_out_drops_a_policy_it_alone_held() {
        use crate::typed::AccountPolicy;
        let p = delegates_at(chain_tx::wallet_delegates::RULE_VERSION);
        let mut s = world();
        let rec = AccountPolicy { policy: any_of(&[W2]), pending: None, seq: 1 };
        typed::put(&mut s, &keys::account_policy(&P), &rec).unwrap();
        let signer = Signer::PreIdentity { address: W2 };
        let run_as = |key_type: u8| {
            let h = TxHeader { principal: ZERO32, key_type, key_id: address_word(&W2), ..TxHeader::default() };
            let mut o = Overlay::new(&s);
            let got = metered(|x| exit(&mut o, x, &IdentityExit { from: P }), &h, &signer, &p).map(|_| ());
            let kept = chain_state::records::exists(&o, &keys::account_policy(&P)).unwrap();
            (got, kept, o.diff().is_empty())
        };
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER)));
        assert_eq!(run_as(chain_tx::wallet_delegates::KEY_TYPE_DELEGATE), (refused, true, true));
        assert_eq!(run_as(chain_tx::approvals::KEY_TYPE_CONTRACT), (Ok(()), false, false));
    }
}

mod delegation_managers {
    use super::*;
    use crate::delegations::query;

    /// The holder, a wallet bound to no identity, and its manager.
    const HOLDER: [u8; 20] = [0x11; 20];
    const MANAGER: [u8; 20] = [0x5e; 20];
    const DELEGATE: [u8; 20] = [0xde; 20];
    const COLLECTION: [u8; 20] = [0x0c; 20];
    const OTHER_COLLECTION: [u8; 20] = [0x0d; 20];
    /// Seconds: the block's, a record's expiry a minute on, and an
    /// appointment's a month on (A4: a 998 counts only with a term).
    const NOW: u64 = BLOCK.time_ms / 1_000;
    const LATER: u64 = NOW + 60;
    const TERM: u64 = NOW + 30 * 86_400;
    /// The longest term, 366 days.
    const MAX: u64 = chain_tx::identity_extras::MAX_TERM_S;

    fn holder() -> B32 {
        address_word(&HOLDER)
    }

    /// `m`'s 998 record for (scope, holder) in collection `c`, expiring at
    /// `expiry`.
    fn appoint(s: &mut State, scope: u8, holder: B32, c: [u8; 20], m: [u8; 20], expiry: u64) {
        let k = DelegationKey {
            scope,
            holder,
            collection: c,
            delegate: m,
            use_case: use_case::SUB_DELEGATION,
            all_tokens: 1,
            token_id: ZERO32,
        };
        let d = Delegation { expiry, source: Delegation::SET, set_height: 1, set_by: HOLDER, ..Delegation::default() };
        delegations::put(s, &k, &d).unwrap();
    }

    fn set_body(scope: u8, holder: B32, c: [u8; 20]) -> DelegationManagerSet {
        DelegationManagerSet {
            scope,
            holder,
            collection: c,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: LATER,
        }
    }

    fn key_of(o: &DelegationManagerSet) -> DelegationKey {
        delegations::set_key(o.scope, o.holder, &o.record())
    }

    fn revoke_of(k: &DelegationKey) -> DelegationRevoke {
        DelegationRevoke {
            scope: k.scope,
            holder: k.holder,
            collection: k.collection,
            delegate: k.delegate,
            use_case: k.use_case,
            all_tokens: k.all_tokens,
            token_id: k.token_id,
        }
    }

    /// Principal zero, signed by `a`'s address account.
    fn pre(a: &[u8; 20]) -> (TxHeader, Signer) {
        (
            TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(a), ..TxHeader::default() },
            Signer::PreIdentity { address: *a },
        )
    }

    /// Principal `p`, signed by its bound wallet `a`.
    fn of(p: B32, a: &[u8; 20]) -> (TxHeader, Signer) {
        (
            TxHeader { principal: p, key_type: 1, key_id: address_word(a), ..TxHeader::default() },
            Signer::Wallet { address: *a },
        )
    }

    fn set_as(s: &mut Overlay<'_, State>, hs: &(TxHeader, Signer), o: &DelegationManagerSet) -> Result<(), Fail> {
        let p = params();
        manager_set(s, &cx(&hs.0, &hs.1, &p), o)
    }

    fn revoke_as(s: &mut Overlay<'_, State>, hs: &(TxHeader, Signer), o: &DelegationRevoke) -> Result<(), Fail> {
        let p = params();
        manager_revoke(s, &cx(&hs.0, &hs.1, &p), o)
    }

    /// A protected holder: one with signing rules, an AccountPolicy record
    /// on its account (an identity's policy for scope 1, the wallet's own
    /// rules on its ADDRESS account for scope 2), in force or with a change
    /// pending. No manager acts for it: SET and REVOKE fail 0x2122, field
    /// 2, writing nothing, the appointment made before the rules came in
    /// included. The record's delegate still renounces it.
    #[test]
    fn no_manager_acts_for_a_protected_holder() {
        use crate::typed::{AccountPolicy, PendingPolicy};
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let over = |xs: &[[u8; 20]]| {
            let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
            let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
            let any = PolicyNode::new(3, (0..xs.len() as u8).collect(), vec![]);
            let nodes: Vec<PolicyNode> = (0..xs.len() as u8).map(m).chain([any]).collect();
            Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
        };
        let change =
            PendingPolicy { kind: PendingPolicy::WEAKENING, policy: over(&[ADDR, HOLDER]), applies_at_ms: u64::MAX };
        let in_force = AccountPolicy { policy: over(&[ADDR]), pending: None, seq: 1 };
        let pending = AccountPolicy { policy: over(&[ADDR]), pending: Some(change), seq: 1 };
        let refused = Err(Fail::field(codes::NOT_MANAGER, 2));
        for (scope, holder) in [(SCOPE_ADDRESS, holder()), (SCOPE_IDENTITY, P)] {
            for rec in [&in_force, &pending] {
                let mut s = state();
                appoint(&mut s, scope, holder, COLLECTION, MANAGER, TERM);
                let body = set_body(scope, holder, COLLECTION);
                let k = key_of(&body);
                let d = Delegation { expiry: LATER, source: Delegation::SET, set_height: 1, ..Delegation::default() };
                delegations::put(&mut s, &k, &d).unwrap();
                // Unprotected, the manager acts.
                assert_eq!(set_as(&mut Overlay::new(&s), &pre(&MANAGER), &body), Ok(()), "scope {scope}");
                assert_eq!(revoke_as(&mut Overlay::new(&s), &pre(&MANAGER), &revoke_of(&k)), Ok(()), "scope {scope}");
                // Protected, neither.
                typed::put(&mut s, &keys::account_policy(&holder), rec).unwrap();
                let mut o = Overlay::new(&s);
                assert_eq!(set_as(&mut o, &pre(&MANAGER), &body), refused, "scope {scope}");
                assert_eq!(revoke_as(&mut o, &pre(&MANAGER), &revoke_of(&k)), refused, "scope {scope}");
                assert!(o.diff().is_empty(), "a refusal writes nothing");
                // The delegate renounces as before.
                let (h, w) = pre(&DELEGATE);
                let p = params();
                assert_eq!(renounce(&mut Overlay::new(&s), &cx(&h, &w, &p), &revoke_of(&k)), Ok(()), "scope {scope}");
            }
        }
    }

    /// A holder wallet bound to an identity whose AccountPolicy exists, in
    /// force or pending, is protected too (scope 2): SET and REVOKE fail
    /// 0x2122, field 2, writing nothing, and the delegate still renounces.
    /// Unbound, or bound to an identity with no policy, the manager acts;
    /// another identity's policy does not protect it.
    #[test]
    fn a_wallet_bound_to_a_policy_identity_is_protected() {
        use crate::typed::{AccountPolicy, PendingPolicy};
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let policy = || {
            let members = vec![PolicyMember { kind: 1, id: address_word(&ADDR) }];
            let nodes = vec![PolicyNode::new(1, vec![], vec![0])];
            Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
        };
        let change = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: policy(), applies_at_ms: u64::MAX };
        let in_force = AccountPolicy { policy: policy(), pending: None, seq: 1 };
        let pending = AccountPolicy { policy: policy(), pending: Some(change), seq: 1 };
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let k = key_of(&body);
        let world = |bound_to: Option<B32>, policy_of: Option<(B32, &AccountPolicy)>| {
            let mut s = state();
            appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
            let d = Delegation { expiry: LATER, source: Delegation::SET, set_height: 1, ..Delegation::default() };
            delegations::put(&mut s, &k, &d).unwrap();
            if let Some(p) = bound_to {
                let b = AddressBinding { principal_id: p, via: 1, ..Default::default() };
                typed::put(&mut s, &keys::address_binding(&HOLDER), &b).unwrap();
            }
            if let Some((p, rec)) = policy_of {
                typed::put(&mut s, &keys::account_policy(&p), rec).unwrap();
            }
            s
        };
        let acts = |s: &State| {
            set_as(&mut Overlay::new(s), &pre(&MANAGER), &body).is_ok()
                && revoke_as(&mut Overlay::new(s), &pre(&MANAGER), &revoke_of(&k)).is_ok()
        };
        let other: B32 = [0xb2; 32];
        assert!(acts(&world(None, None)), "unbound");
        assert!(acts(&world(Some(P), None)), "bound to an identity with no policy");
        assert!(acts(&world(None, Some((P, &in_force)))), "unbound: P's policy is not the wallet's");
        assert!(acts(&world(Some(P), Some((other, &in_force)))), "another identity's policy");
        let refused = Err(Fail::field(codes::NOT_MANAGER, 2));
        for rec in [&in_force, &pending] {
            let s = world(Some(P), Some((P, rec)));
            let mut o = Overlay::new(&s);
            assert_eq!(set_as(&mut o, &pre(&MANAGER), &body), refused);
            assert_eq!(revoke_as(&mut o, &pre(&MANAGER), &revoke_of(&k)), refused);
            assert!(o.diff().is_empty(), "a refusal writes nothing");
            let (h, w) = pre(&DELEGATE);
            let p = params();
            assert_eq!(renounce(&mut Overlay::new(&s), &cx(&h, &w, &p), &revoke_of(&k)), Ok(()));
        }
    }

    /// An imported 998 record (source IMPORTED) never appoints, within the
    /// term or not: only a record set on the chain does.
    #[test]
    fn an_imported_appointment_never_appoints() {
        let mut s = state();
        let k = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: holder(),
            collection: COLLECTION,
            delegate: MANAGER,
            use_case: use_case::SUB_DELEGATION,
            all_tokens: 1,
            token_id: ZERO32,
        };
        let d = Delegation { expiry: TERM, source: Delegation::IMPORTED, ..Delegation::default() };
        delegations::put(&mut s, &k, &d).unwrap();
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let refused = Err(Fail::field(codes::NOT_MANAGER, 2));
        assert_eq!(set_as(&mut Overlay::new(&s), &pre(&MANAGER), &body), refused);
        // Nor revokes: the holder's record stays.
        let record = key_of(&body);
        let set = Delegation { expiry: LATER, source: Delegation::SET, set_height: 1, ..Delegation::default() };
        delegations::put(&mut s, &record, &set).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(revoke_as(&mut o, &pre(&MANAGER), &revoke_of(&record)), Err(Fail::field(codes::NOT_MANAGER, 2)));
        assert!(o.diff().is_empty(), "the record stays");
    }

    /// An imported 998 record for the collection is passed over, and the
    /// record for every collection, set on the chain, still appoints: the
    /// fallback reads it, for SET and REVOKE alike.
    #[test]
    fn an_imported_appointment_falls_back_to_every_collection() {
        let mut s = state();
        let k = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: holder(),
            collection: COLLECTION,
            delegate: MANAGER,
            use_case: use_case::SUB_DELEGATION,
            all_tokens: 1,
            token_id: ZERO32,
        };
        let d = Delegation { expiry: TERM, source: Delegation::IMPORTED, ..Delegation::default() };
        delegations::put(&mut s, &k, &d).unwrap();
        appoint(&mut s, SCOPE_ADDRESS, holder(), ALL_COLLECTIONS, MANAGER, TERM);
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        assert_eq!(set_as(&mut Overlay::new(&s), &pre(&MANAGER), &body), Ok(()));
        let record = key_of(&body);
        let set = Delegation { expiry: LATER, source: Delegation::SET, set_height: 1, ..Delegation::default() };
        delegations::put(&mut s, &record, &set).unwrap();
        assert_eq!(revoke_as(&mut Overlay::new(&s), &pre(&MANAGER), &revoke_of(&record)), Ok(()));
    }

    #[test]
    fn a_manager_writes_the_holders_record_with_principal_zero_or_its_own() {
        let mut s = state();
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        // The manager signs as its address account, and as a wallet of P,
        // the testkit's identity (ADDR): the right is the wallet's own.
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, ADDR, LATER);
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        for hs in [pre(&MANAGER), of(P, &ADDR)] {
            let m = match hs.1 {
                Signer::PreIdentity { address } | Signer::Wallet { address } => address,
                _ => unreachable!(),
            };
            let mut o = Overlay::new(&s);
            set_as(&mut o, &hs, &body).unwrap();
            let d = delegations::get(&o, &key_of(&body)).unwrap().unwrap();
            assert_eq!(
                d,
                Delegation {
                    expiry: LATER,
                    source: Delegation::SET,
                    set_height: BLOCK.height,
                    eth_block: 0,
                    log_index: 0,
                    set_by: m
                }
            );
            // The record and its two indexes.
            assert_eq!(o.diff().len(), 3);
            assert_eq!(query::check_indexes(&o), Ok(3));
        }
    }

    #[test]
    fn a_set_replaces_the_record_and_keeps_its_indexes() {
        let mut s = state();
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let mut o = Overlay::new(&s);
        set_as(&mut o, &pre(&MANAGER), &body).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        let mut o = Overlay::new(&s);
        set_as(&mut o, &pre(&MANAGER), &DelegationManagerSet { expiry: LATER + 1, ..body }).unwrap();
        assert_eq!(o.diff().len(), 1, "only the record changes");
        assert_eq!(delegations::get(&o, &key_of(&body)).unwrap().unwrap().expiry, LATER + 1);
    }

    #[test]
    fn a_manager_for_every_collection_writes_in_any() {
        let mut s = state();
        appoint(&mut s, SCOPE_ADDRESS, holder(), ALL_COLLECTIONS, MANAGER, TERM);
        for c in [COLLECTION, OTHER_COLLECTION, ALL_COLLECTIONS] {
            let mut o = Overlay::new(&s);
            assert_eq!(set_as(&mut o, &pre(&MANAGER), &set_body(SCOPE_ADDRESS, holder(), c)), Ok(()), "{c:?}");
        }
        // A collection's record out of term (expired, never ending, or
        // more than 366 days on) leaves the every-collection one to read.
        for out in [NOW, 0, NOW + MAX + 1] {
            appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, out);
            let mut o = Overlay::new(&s);
            let r = set_as(&mut o, &pre(&MANAGER), &set_body(SCOPE_ADDRESS, holder(), COLLECTION));
            assert_eq!(r, Ok(()), "{out}");
        }
    }

    #[test]
    fn manager_set_refusals() {
        let mut s = state();
        let not = Err(Fail::field(codes::NOT_MANAGER, 2));
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let fail = |s: &State, hs: (TxHeader, Signer), o: &DelegationManagerSet| {
            let mut ov = Overlay::new(s);
            let r = set_as(&mut ov, &hs, o);
            assert!(ov.diff().is_empty(), "a refusal writes nothing");
            r
        };
        // No 998 record at all.
        assert_eq!(fail(&s, pre(&MANAGER), &body), not);
        // A manager for another collection only, or of another holder, or a
        // record of another use case.
        appoint(&mut s, SCOPE_ADDRESS, holder(), OTHER_COLLECTION, MANAGER, TERM);
        appoint(&mut s, SCOPE_ADDRESS, address_word(&[0x12; 20]), COLLECTION, MANAGER, 0);
        let k3 = DelegationKey { use_case: 3, ..key_of(&body) };
        let k3 = DelegationKey { delegate: MANAGER, ..k3 };
        delegations::put(&mut s, &k3, &Delegation { source: Delegation::SET, ..Delegation::default() }).unwrap();
        assert_eq!(fail(&s, pre(&MANAGER), &body), not);
        // Expired at the block's time, in the collection and for every
        // collection.
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, NOW);
        appoint(&mut s, SCOPE_ADDRESS, holder(), ALL_COLLECTIONS, MANAGER, NOW - 1);
        assert_eq!(fail(&s, pre(&MANAGER), &body), not);
        // Another wallet than the manager.
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, LATER);
        assert_eq!(fail(&s, pre(&[0x5f; 20]), &body), not);
        assert_eq!(set_as(&mut Overlay::new(&s), &pre(&MANAGER), &body), Ok(()));
        // A manager for one collection writes for no other, nor for every
        // collection.
        assert_eq!(fail(&s, pre(&MANAGER), &set_body(SCOPE_ADDRESS, holder(), [0x0e; 20])), not);
        assert_eq!(fail(&s, pre(&MANAGER), &set_body(SCOPE_ADDRESS, holder(), ALL_COLLECTIONS)), not);
        // A4: an appointment counts only with a term: none (0), or more
        // than 366 days on, makes no manager.
        for out in [0, NOW + MAX + 1] {
            appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, out);
            assert_eq!(fail(&s, pre(&MANAGER), &body), not, "appointment until {out}");
        }
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, NOW + MAX);
        assert_eq!(set_as(&mut Overlay::new(&s), &pre(&MANAGER), &body), Ok(()), "366 days to the second");
    }

    /// A4's check 2: the record's expiry a term (A2's) and no later than
    /// the appointment's, else 0x2123 field 8, after check 1.
    #[test]
    fn a_managers_record_keeps_within_its_term() {
        let mut s = state();
        let term = Err(Fail::field(codes::DELEGATION_TERM, 8));
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let with = |expiry: u64| DelegationManagerSet { expiry, ..body };
        let go = |s: &State, o: &DelegationManagerSet| {
            let mut ov = Overlay::new(s);
            let r = set_as(&mut ov, &pre(&MANAGER), o);
            assert_eq!(r.is_err(), ov.diff().is_empty());
            r
        };
        // 1 before 2: no manager, and no term either.
        assert_eq!(go(&s, &with(0)), Err(Fail::field(codes::NOT_MANAGER, 2)));
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        for bad in [0, NOW - 1, NOW, TERM + 1, NOW + MAX + 1, u64::MAX] {
            assert_eq!(go(&s, &with(bad)), term, "expiry {bad}");
        }
        for good in [NOW + 1, LATER, TERM] {
            assert_eq!(go(&s, &with(good)), Ok(()), "expiry {good}");
        }
        // Under an appointment for every collection, its expiry bounds.
        let mut s = state();
        appoint(&mut s, SCOPE_ADDRESS, holder(), ALL_COLLECTIONS, MANAGER, LATER);
        assert_eq!(go(&s, &with(LATER)), Ok(()));
        assert_eq!(go(&s, &with(LATER + 1)), term);
    }

    /// M1: an identity holder must be an ACTIVE PERSON, so the manager of
    /// an identity that merged writes nothing; the same code.
    #[test]
    fn an_identity_holder_must_be_an_active_person() {
        let mut s = state();
        appoint(&mut s, SCOPE_IDENTITY, P, COLLECTION, MANAGER, TERM);
        let body = set_body(SCOPE_IDENTITY, P, COLLECTION);
        let mut o = Overlay::new(&s);
        assert_eq!(set_as(&mut o, &pre(&MANAGER), &body), Ok(()));
        for (kind, status) in [
            (Principal::PERSON, Principal::MERGING),
            (Principal::PERSON, Principal::MERGED),
            (Principal::PERSON, Principal::HELD),
            (Principal::SHARED, Principal::ACTIVE),
        ] {
            typed::put(&mut s, &keys::principal(&P), &Principal { kind, status, ..principal() }).unwrap();
            let mut o = Overlay::new(&s);
            let r = set_as(&mut o, &pre(&MANAGER), &body);
            assert_eq!(r, Err(Fail::field(codes::NOT_MANAGER, 2)), "{kind} {status}");
        }
        // No Principal record: no identity.
        let gone: B32 = [0xee; 32];
        appoint(&mut s, SCOPE_IDENTITY, gone, COLLECTION, MANAGER, TERM);
        let mut o = Overlay::new(&s);
        let r = set_as(&mut o, &pre(&MANAGER), &set_body(SCOPE_IDENTITY, gone, COLLECTION));
        assert_eq!(r, Err(Fail::field(codes::NOT_MANAGER, 2)));
    }

    #[test]
    fn a_manager_revokes_any_record_of_its_holder() {
        let mut s = state();
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        // An imported record of the holder's, which the manager did not
        // write.
        let e = delegations::ImportedDelegation {
            delegator: HOLDER,
            collection: COLLECTION,
            delegate: DELEGATE,
            use_case: 5,
            expiry: 0,
            all_tokens: 0,
            token_id: [9; 32],
            eth_block: 17_200_000,
            log_index: 3,
        };
        let (ki, di) = delegations::imported(&e, 2);
        delegations::write_new(&mut s, &ki, &di).unwrap();
        let mut o = Overlay::new(&s);
        revoke_as(&mut o, &pre(&MANAGER), &revoke_of(&ki)).unwrap();
        assert_eq!(delegations::get(&o, &ki), Ok(None));
        // Its two index records went with it; the 998 record stays.
        assert_eq!(query::check_indexes(&o), Ok(1));
        assert_eq!(o.diff().len(), 3);
    }

    #[test]
    fn manager_revoke_refusals_in_order() {
        let mut s = state();
        let (ki, di) = delegations::imported(
            &delegations::ImportedDelegation {
                delegator: HOLDER,
                collection: COLLECTION,
                delegate: DELEGATE,
                use_case: 5,
                expiry: 0,
                all_tokens: 1,
                token_id: ZERO32,
                eth_block: 1,
                log_index: 0,
            },
            2,
        );
        let fail = |s: &State, k: &DelegationKey| {
            let mut o = Overlay::new(s);
            let r = revoke_as(&mut o, &pre(&MANAGER), &revoke_of(k));
            assert!(o.diff().is_empty(), "a refusal writes nothing");
            r
        };
        // 1 before 2: no manager, and no record either.
        assert_eq!(fail(&s, &ki), Err(Fail::field(codes::NOT_MANAGER, 2)));
        // 2: a manager, and no record.
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        assert_eq!(fail(&s, &ki), Err(Fail::field(codes::DELEGATION_ABSENT, 0)));
        // A dismissed manager: the record is there, its 998 record revoked
        // by the holder.
        delegations::write_new(&mut s, &ki, &di).unwrap();
        let k998 = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: holder(),
            collection: COLLECTION,
            delegate: MANAGER,
            use_case: use_case::SUB_DELEGATION,
            all_tokens: 1,
            token_id: ZERO32,
        };
        delegations::remove(&mut s, &k998).unwrap();
        assert_eq!(fail(&s, &ki), Err(Fail::field(codes::NOT_MANAGER, 2)));
    }

    #[test]
    fn a_delegate_renounces_what_names_it_bound_or_not() {
        let mut s = state();
        // Two records naming DELEGATE: the holder's wallet record and P's
        // identity record; and the manager's 998.
        let wallet_rec = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: holder(),
            collection: COLLECTION,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
        };
        let identity_rec = DelegationKey { scope: SCOPE_IDENTITY, holder: P, ..wallet_rec };
        for k in [wallet_rec, identity_rec] {
            let d = Delegation { source: Delegation::SET, set_by: HOLDER, ..Delegation::default() };
            delegations::put(&mut s, &k, &d).unwrap();
        }
        appoint(&mut s, SCOPE_ADDRESS, holder(), COLLECTION, MANAGER, TERM);
        let p = params();
        for k in [wallet_rec, identity_rec] {
            let (h, signer) = pre(&DELEGATE);
            let mut o = Overlay::new(&s);
            renounce(&mut o, &cx(&h, &signer, &p), &revoke_of(&k)).unwrap();
            assert_eq!(delegations::get(&o, &k), Ok(None));
            assert_eq!(query::check_indexes(&o), Ok(2));
        }
        // A delegate bound to an identity renounces with its principal
        // (step 9 resolved it to a wallet of P): the identity pays, the
        // right is the wallet's, and the handler reads no binding.
        let (h, signer) = of(P, &DELEGATE);
        let mut o = Overlay::new(&s);
        renounce(&mut o, &cx(&h, &signer, &p), &revoke_of(&wallet_rec)).unwrap();
        assert_eq!(delegations::get(&o, &wallet_rec), Ok(None));
        // A manager renounces its own 998 record: its right ends.
        let k998 = DelegationKey { delegate: MANAGER, use_case: use_case::SUB_DELEGATION, ..wallet_rec };
        let (h, signer) = pre(&MANAGER);
        let mut o = Overlay::new(&s);
        renounce(&mut o, &cx(&h, &signer, &p), &revoke_of(&k998)).unwrap();
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        assert_eq!(set_as(&mut o, &pre(&MANAGER), &body), Err(Fail::field(codes::NOT_MANAGER, 2)));
    }

    #[test]
    fn renounce_refusals() {
        let s = state();
        let p = params();
        let k = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: holder(),
            collection: COLLECTION,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
        };
        // No such record: 0x2120, detail 0.
        let (h, signer) = pre(&DELEGATE);
        let mut o = Overlay::new(&s);
        let r = renounce(&mut o, &cx(&h, &signer, &p), &revoke_of(&k));
        assert_eq!(r, Err(Fail::field(codes::DELEGATION_ABSENT, 0)));
        assert!(o.diff().is_empty());
        // Another delegate than the signer never passes step 6; past it,
        // the block stops.
        let (h, signer) = pre(&MANAGER);
        let r = renounce(&mut Overlay::new(&s), &cx(&h, &signer, &p), &revoke_of(&k));
        assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))));
    }

    #[test]
    fn a_session_key_never_reaches_these_handlers() {
        let s = state();
        let (h, p) = (session_header(), params());
        let g = session(live_grant());
        let body = set_body(SCOPE_ADDRESS, holder(), COLLECTION);
        let mut o = Overlay::new(&s);
        assert!(matches!(manager_set(&mut o, &cx(&h, &g, &p), &body), Err(Fail::Stop(ExecError::Invariant(_)))));
        let k = revoke_of(&key_of(&body));
        assert!(matches!(manager_revoke(&mut o, &cx(&h, &g, &p), &k), Err(Fail::Stop(ExecError::Invariant(_)))));
        assert!(matches!(renounce(&mut o, &cx(&h, &g, &p), &k), Err(Fail::Stop(ExecError::Invariant(_)))));
        assert!(o.diff().is_empty());
    }
}

mod delegation_set_terms {
    use super::*;

    const DELEGATE: [u8; 20] = [0xde; 20];
    const NOW: u64 = BLOCK.time_ms / 1_000;
    const MAX: u64 = chain_tx::identity_extras::MAX_TERM_S;

    fn body(use_case: u16, delegate: [u8; 20], expiry: u64) -> DelegationSet {
        DelegationSet { collection: ALL_COLLECTIONS, delegate, use_case, all_tokens: 1, token_id: ZERO32, expiry }
    }

    /// DELEGATION_SET by `a`, principal zero or P, under `p`; its opWork
    /// beyond the base.
    fn set_by(s: &State, principal: B32, a: [u8; 20], o: &DelegationSet, p: &Params) -> Result<u64, Fail> {
        let h = TxHeader { principal, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
        let signer =
            if principal == ZERO32 { Signer::PreIdentity { address: a } } else { Signer::Wallet { address: a } };
        let mut ov = Overlay::new(s);
        let r = metered(|c| crate::handlers::delegation::set(&mut ov, c, o), &h, &signer, p);
        assert_eq!(r.is_err(), ov.diff().is_empty(), "a refusal writes nothing, a set writes");
        r
    }

    /// A2: a record of any use case but 997 needs a term, 0x2123 field 6;
    /// with principal zero or P alike.
    #[test]
    fn a_record_needs_a_term() {
        let (s, p) = (state(), params());
        let term = Err(Fail::field(codes::DELEGATION_TERM, 6));
        for (principal, a) in [(ZERO32, [0x44; 20]), (P, ADDR)] {
            for u in [1, 2, 17, 998] {
                for bad in [0, NOW - 1, NOW, NOW + MAX + 1, u64::MAX] {
                    assert_eq!(set_by(&s, principal, a, &body(u, DELEGATE, bad), &p), term, "use case {u}, {bad}");
                }
                for good in [NOW + 1, NOW + MAX] {
                    assert_eq!(set_by(&s, principal, a, &body(u, DELEGATE, good), &p), Ok(0), "use case {u}");
                }
            }
        }
    }

    /// A2's exception: a 997 needs no term, but P's own bound wallet as
    /// its delegate, with principal P, else 0x2124 field 2; the binding is
    /// read, at the present or absent price.
    #[test]
    fn a_primary_address_is_a_wallet_of_the_identity() {
        let mut s = state();
        let q = [0xb2; 32];
        let qaddr = [0xb2; 20];
        typed::put(&mut s, &keys::address_binding(&qaddr), &AddressBinding { principal_id: q, ..Default::default() })
            .unwrap();
        let p = params();
        let (read, absent) = (p.prices().read(), p.prices().absent());
        let not = Err(Fail::field(codes::PRIMARY_NOT_BOUND, 2));
        // P's own wallet, no end date or any: set, one present read.
        for expiry in [0, NOW, u64::MAX] {
            assert_eq!(set_by(&s, P, ADDR, &body(997, ADDR, expiry), &p), Ok(read), "{expiry}");
        }
        // An outside wallet, bound to no identity: refused, one absent read.
        assert_eq!(set_by(&s, P, ADDR, &body(997, [0x44; 20], 0), &p), not);
        let h = TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..TxHeader::default() };
        let m = Meter::unlimited();
        let w = wallet();
        let r = crate::handlers::delegation::set(
            &mut Overlay::new(&s),
            &Cx { meter: &m, ..cx(&h, &w, &p) },
            &body(997, [0x44; 20], 0),
        );
        assert_eq!((r, m.op_work()), (Err(Fail::field(codes::PRIMARY_NOT_BOUND, 2)), absent));
        // A wallet of another identity.
        assert_eq!(set_by(&s, P, ADDR, &body(997, qaddr, 0), &p), not);
        // Principal zero: a wallet's own record is no identity's primary
        // address, with no read.
        assert_eq!(set_by(&s, ZERO32, ADDR, &body(997, ADDR, 0), &p), not);
    }

    /// Without the identity extras' rules (rule versions 6 to 8) nothing of
    /// it applies: no term, and a 997 to an outside wallet.
    #[test]
    fn before_the_identity_extras_nothing_changes() {
        let s = state();
        let p = Params::new(Rules::ptdh_preview([0; 32]));
        assert!(!p.identity_extras);
        assert_eq!(set_by(&s, ZERO32, [0x44; 20], &body(2, DELEGATE, 0), &p), Ok(0));
        assert_eq!(set_by(&s, P, ADDR, &body(997, [0x44; 20], 0), &p), Ok(0));
        assert_eq!(set_by(&s, P, ADDR, &body(3, DELEGATE, NOW + MAX + 1), &p), Ok(0));
    }
}

/// Each is dispatched (`handlers::run`) and supported.
#[test]
fn the_five_are_dispatched() {
    let release = Op::HandleRelease(HandleRelease { expected_current: "alice_1".into() });
    let exit_op = Op::IdentityExit(IdentityExit { from: P });
    for op in [&release, &exit_op] {
        assert!(crate::handlers::supports(op), "0x{:04X}", op.code());
    }
    let s = state();
    let (h, w, p) = (wallet_header(), wallet(), params());
    let mut o = Overlay::new(&s);
    crate::handlers::run(&mut o, &cx(&h, &w, &p), &release).unwrap();
    assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap().handle, "");
    let k = DelegationRevoke {
        scope: SCOPE_ADDRESS,
        holder: address_word(&[0x11; 20]),
        collection: ALL_COLLECTIONS,
        delegate: ADDR,
        use_case: 1,
        all_tokens: 1,
        token_id: ZERO32,
    };
    for op in [
        Op::DelegationManagerSet(DelegationManagerSet {
            scope: k.scope,
            holder: k.holder,
            collection: k.collection,
            delegate: k.delegate,
            use_case: 1,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        }),
        Op::DelegationManagerRevoke(k),
        Op::DelegationRenounce(k),
    ] {
        assert!(crate::handlers::supports(&op));
        // Each reaches its handler: a refusal of its own, not unsupported.
        let r = crate::handlers::run(&mut Overlay::new(&s), &cx(&h, &w, &p), &op);
        assert!(matches!(r, Err(Fail::Rule(_))), "0x{:04X}: {r:?}", op.code());
    }
}
