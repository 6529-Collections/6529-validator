//! The live key is necessary, never sufficient to admit a decision.
//! The serving and comparison fixtures do not issue real signatures.
use super::*;

#[test]
fn aligned_grant_is_not_an_independent_approval_of_a_key_or_an_act() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let selection = roster::select(&s, cx, &ID).unwrap();
            let d = candidate(cx, &selection);
            current_key(&s, cx, &d).unwrap();
            let roots = s.roots();
            assert!(matches!(install(&mut s, cx, &d), Err(Fail::Rule(e)) if e.code == codes::NOT_RELEASED));
            assert_eq!(s.roots(), roots);
            let approved = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &approved, 1, 0);
            prepare(&mut s, &p, &a, 0, NOW + 500);
            let before = s.roots();
            assert!(matches!(submit(&mut s, cx, &a, None, &[]), Err(Fail::Rule(e)) if e.code == codes::NOT_RELEASED));
            assert_eq!(s.roots(), before);
            assert_eq!(paid(&s, &p), 0);
        });
    }
}

#[test]
fn a_term_is_thirty_days_from_release_and_never_extends_a_grant() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let end = chain_tx::champion_keys::term_start(NOW - 1, 1).unwrap();
        assert_eq!(end, NOW - 1 + 30 * DAY_MS);
        live_key(&s, &at(cx, 504, end - 1), &d).unwrap();
        let expired = live_key(&s, &at(cx, 505, end), &d);
        assert!(matches!(expired, Err(Fail::Rule(e)) if e.code == codes::TERM_CLOSED));
        let k = keys::capability(&d.grant_id);
        let mut grant = typed::get::<typed::Capability, _>(&s, &k).unwrap();
        grant.expires_at = NOW + 6;
        typed::put(&mut s, &k, &grant).unwrap();
        live_key(&s, &at(cx, 504, NOW + 5), &d).unwrap();
        let revoked = live_key(&s, &at(cx, 505, NOW + 6), &d);
        assert!(matches!(revoked, Err(Fail::Rule(e)) if e.code == codes::GRANT_INACTIVE));
    });
}

#[test]
fn revoked_public_grant_or_key_after_a_pause_cannot_resume_a_payment() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &d, 1, 200_000);
            prepare(&mut s, &p, &a, 200_000, NOW + 500);
            schedule(&mut s, cx, &d, &a, &snapshot(a.request.digest, lifecycle::ACT));
            frozen_until(&mut s, NOW + 40);
            assert_eq!(run_due(&mut s, &at(cx, 504, NOW + 10), 1, WORK).unwrap(), (1, WORK));
            let left = budget::remaining(&s, &d.bill).unwrap();
            for change in 0..3 {
                let mut replica = s.fork();
                match change {
                    0 => {
                        let slot = keys::session_key(&ID, &d.key_id);
                        let mut key = typed::get::<typed::SessionKey, _>(&replica, &slot).unwrap();
                        key.revoked_height = 505;
                        key.status = typed::SessionKey::REVOKED;
                        typed::put(&mut replica, &slot, &key).unwrap();
                    }
                    1 => {
                        let slot = keys::capability(&d.grant_id);
                        let mut grant = typed::get::<typed::Capability, _>(&replica, &slot).unwrap();
                        grant.expires_at = NOW + 40;
                        typed::put(&mut replica, &slot, &grant).unwrap();
                    }
                    _ => {
                        let slot = keys::champion_term_key(&ID, d.term);
                        let mut active = typed::get::<typed::ChampionTermKey, _>(&replica, &slot).unwrap();
                        active.grant_id = [97; 32];
                        typed::put(&mut replica, &slot, &active).unwrap();
                    }
                }
                let resumed = run_due(&mut replica, &at(cx, 506, NOW + 40), 1, WORK).unwrap();
                assert_eq!(resumed, (1, WORK));
                assert_eq!(paid(&replica, &p), 0);
                assert_eq!(budget::remaining(&replica, &d.bill).unwrap(), left);
                assert_eq!(read_word(&replica, &receipt(&a.request.digest)).unwrap(), Some(ZERO32));
            }
        });
    }
}

#[test]
fn a_new_term_has_its_own_draw_and_cannot_reuse_a_retired_record_shape() {
    let p = profile(19);
    let (mut s, list) = setup(64, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        let r = committee::historical(&s, &a.request).unwrap();
        assert_eq!(r.members.len(), 64);
        assert_eq!((r.result.draw_seats, r.result.threshold, r.result.floor), (4, 3, 4));
        let mut encoded = r.bytes();
        assert_eq!(encoded[0], 2);
        encoded[0] = 1;
        assert!(Record::parse(&encoded).is_err());
        for field in 0..7 {
            let mut altered = r.clone();
            let next = &mut altered.result;
            match field {
                0 => next.floor = 3,
                1 => next.draw_seats = 3,
                2 => next.key_id = [45; 32],
                3 => next.grant_id = ZERO32,
                4 => next.authority = ZERO32,
                5 => next.transcript = ZERO32,
                _ => next.term = u32::MAX,
            }
            assert!(altered.check_shape().is_err());
        }
    });
}
