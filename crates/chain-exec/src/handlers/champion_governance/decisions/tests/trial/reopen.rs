//! Restart a synthetic transaction after the outer fee step has completed.
//! Validate the durable receipt using its wire fields, independent of the
//! transaction implementation's fee and receipt encoders.
use super::*;
use chain_state::{state::StateView, store::FileStore, Diff, State};
use std::{collections::BTreeMap, fs, path::PathBuf};

struct RestartStore(PathBuf);

impl RestartStore {
    fn create(initial: &State, height: u64, tag: &str) -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let path = root.join(format!("champion-replay-{tag}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let db = Self(path);
        let seed: Diff = initial.entries().unwrap().into_iter().map(|(key, value)| (key, Some(value))).collect();
        FileStore::open(&db.0).unwrap().commit(height, &seed).unwrap();
        drop(db.open(height, initial));
        db
    }

    fn open(&self, height: u64, expected: &State) -> FileStore {
        let stored = FileStore::open(&self.0).unwrap();
        assert_eq!(stored.height(), Some(height));
        assert_eq!(stored.cut_bytes(), 0);
        assert_eq!(stored.state().roots(), expected.roots());
        assert_eq!(stored.state().entries().unwrap(), expected.entries().unwrap());
        stored
    }

    // Execute independently from memory and from the last reopened image.
    // Commit only the exact changed keys, including deletions.
    fn advance(&self, live: &mut State, height: u64, step: impl Fn(&mut State)) {
        let mut db = self.open(height - 1, live);
        let mut cold = db.state().copy_full();
        step(live);
        step(&mut cold);
        assert_eq!(live.roots(), cold.roots());
        assert_eq!(live.entries().unwrap(), cold.entries().unwrap());
        let old: BTreeMap<_, _> = db.state().entries().unwrap().into_iter().collect();
        let new: BTreeMap<_, _> = cold.entries().unwrap().into_iter().collect();
        let mut diff = Diff::new();
        for (k, v) in &new {
            if old.get(k) != Some(v) {
                diff.insert(k.clone(), Some(v.clone()));
            }
        }
        for k in old.keys() {
            if !new.contains_key(k) {
                diff.insert(k.clone(), None);
            }
        }
        assert!(!diff.is_empty());
        if height == 503 {
            db.commit(height, &diff).unwrap();
            db.compact().unwrap();
        } else {
            let prepared = db.state().prepare(diff).unwrap();
            db.commit_prepared(height, prepared).unwrap();
        }
        drop(db);
        drop(self.open(height, live));
    }

    fn close(self) {
        let root = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(self.0.canonicalize().unwrap().parent(), Some(root.as_path()));
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Terminal {
    source: [u8; 32],
    op: u16,
    tx: [u8; 32],
    champion: [u8; 32],
    height: u64,
    transaction: u32,
    principal: u128,
    fee: u128,
    applied: bool,
}

impl Terminal {
    fn key(&self) -> Vec<u8> {
        let mut key = vec![0xe1, 0x73, 4];
        key.extend(self.source);
        key
    }

    fn check(&self, s: &State) {
        let mut bytes = vec![0xe1, 0x73, 0, 1, if self.applied { 1 } else { 2 }];
        bytes.extend(self.op.to_be_bytes());
        bytes.extend(self.tx);
        bytes.extend(self.champion);
        bytes.extend(self.height.to_be_bytes());
        bytes.extend(self.transaction.to_be_bytes());
        bytes.extend(0u32.to_be_bytes());
        bytes.extend(self.principal.to_be_bytes());
        bytes.extend(self.fee.to_be_bytes());
        assert_eq!(bytes.len(), 119);
        assert_eq!(s.get(&self.key()).unwrap(), Some(bytes));
    }
}

fn check_restart(version: u32, fail_key: bool, fail_action: bool) {
    let p = profile(version);
    let (mut live, list) = setup(5, &p);
    let tag = format!("{version}-{fail_key}-{fail_action}");
    let db = RestartStore::create(&live, 502, &tag);
    let key_fee = price(&p, 1427, if fail_key { MAX_WORK } else { CURRENT });
    let (key, first) = fee_context(&p, &list, true, |cx| {
        let d = approved_term(cx);
        let accepted = Terminal {
            source: d.source,
            op: wire::RESHARE,
            tx: *cx.tx_id,
            champion: ID,
            height: 503,
            transaction: d.at.transaction,
            principal: 0,
            fee: key_fee,
            applied: !fail_key,
        };
        db.advance(&mut live, 503, |s| {
            assert!(s.get(&accepted.key()).unwrap().is_none());
            let work = if fail_key { MAX_WORK + 1 } else { CURRENT };
            let (code, charge) = pay(s, cx, fixture(cx, d, None), work).unwrap();
            assert_eq!(code, if fail_key { codes::WORK_EXHAUSTED } else { 0 });
            assert_eq!(exact(&p, charge, 1427, work.min(MAX_WORK)), key_fee);
            totals(s, &p, key_fee, 0);
            accepted.check(s);
            let saved = previous(s, &ID, 1).unwrap();
            assert_eq!(saved, (!fail_key).then_some((d, Vec::new())));
        });
        let reopened = db.open(503, &live);
        accepted.check(reopened.state());
        let mut replay = reopened.state().copy_full();
        let later = Block { height: 504, time_ms: NOW };
        let retry = Cx { tx_id: &[98; 32], block: &later, ..*cx };
        let mut again = d;
        again.at.height = 504;
        let attempt = pay(&mut replay, &retry, fixture(&retry, again, None), CURRENT);
        assert!(matches!(attempt, Err(Fail::Rule(r)) if r.code == codes::ALREADY_EXISTS));
        assert_eq!(replay.entries().unwrap(), live.entries().unwrap());
        totals(&replay, &p, key_fee, 0);
        (d, accepted)
    });
    if fail_key {
        db.close();
        return;
    }

    fee_context(&p, &list, false, |cx| {
        let a = direct(&live, cx, &key);
        let work = if fail_action { MAX_WORK + 1 } else { CURRENT };
        let fee = price(&p, 1049, work.min(MAX_WORK));
        let amount = if fail_action { 0 } else { PAY };
        let second = Terminal {
            source: a.request.source,
            op: lifecycle::ACT,
            tx: *cx.tx_id,
            champion: ID,
            height: 504,
            transaction: a.request.at.transaction,
            principal: amount,
            fee,
            applied: !fail_action,
        };
        assert_ne!(first.source, second.source);
        db.advance(&mut live, 504, |s| {
            first.check(s);
            assert!(s.get(&second.key()).unwrap().is_none());
            let verified = fixture(cx, key, Some(a.clone()));
            let (code, charge) = pay(s, cx, verified, work).unwrap();
            assert_eq!(code, if fail_action { codes::WORK_EXHAUSTED } else { 0 });
            assert_eq!(exact(&p, charge, 1049, work.min(MAX_WORK)), fee);
            totals(s, &p, key_fee + fee, amount);
            assert_eq!(paid(s, &p), amount);
            first.check(s);
            second.check(s);
        });

        let reopened = db.open(504, &live);
        first.check(reopened.state());
        second.check(reopened.state());
        let mut replay = reopened.state().copy_full();
        let later = Block { height: 505, time_ms: NOW };
        let retry = Cx { tx_id: &[99; 32], block: &later, ..*cx };
        let mut again = a;
        again.request.at.height = 505;
        let approval = fixture(&retry, key, Some(again));
        let attempt = pay(&mut replay, &retry, approval, CURRENT);
        assert!(matches!(attempt, Err(Fail::Rule(r)) if r.code == codes::ALREADY_EXISTS));
        assert_eq!(replay.roots(), live.roots());
        assert_eq!(replay.entries().unwrap(), live.entries().unwrap());
        totals(&replay, &p, key_fee + fee, amount);
        assert_eq!(paid(&replay, &p), amount);
        first.check(&replay);
        second.check(&replay);
    });
    db.close();
}

#[test]
fn successful_key_and_payment_remain_single_charge_on_restart() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        check_restart(version, false, false);
    }
}

#[test]
fn exhausted_sources_remain_spent_after_compaction_and_reopen() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        check_restart(version, true, false);
        check_restart(version, false, true);
    }
}

#[test]
fn a_revocation_committed_after_appointment_vetoes_payment_on_reopen() {
    let p = profile(19);
    let (mut live, list) = setup(5, &p);
    let db = RestartStore::create(&live, 502, "revoked");
    let key = fee_context(&p, &list, true, |cx| {
        let d = approved_term(cx);
        db.advance(&mut live, 503, |s| {
            let (code, charge) = pay(s, cx, fixture(cx, d, None), CURRENT).unwrap();
            assert_eq!(code, 0);
            exact(&p, charge, 1427, CURRENT);
        });
        d
    });
    // Persist a synthetic revocation independently of the still-live
    // permission carried by the helper's original session context.
    db.advance(&mut live, 504, |s| {
        let k = keys::session_key(&ID, &key.key_id);
        let mut current = typed::get::<typed::SessionKey, _>(s, &k).unwrap();
        current.revoked_height = 504;
        typed::put(s, &k, &current).unwrap();
    });
    fee_context(&p, &list, false, |cx| {
        let block = Block { height: 505, time_ms: NOW };
        let next = Cx { block: &block, ..*cx };
        let opened = db.open(504, &live);
        let mut restored = opened.state().copy_full();
        let a = direct(&restored, &next, &key);
        let source = a.request.source;
        let approval = fixture(&next, key, Some(a));
        let result = pay(&mut restored, &next, approval, CURRENT);
        assert!(matches!(result, Err(Fail::Rule(r)) if r.code == codes::KEY_REVOKED));
        assert_eq!(restored.entries().unwrap(), live.entries().unwrap());
        assert_eq!(restored.roots(), live.roots());
        assert!(restored.get(&terminal_key(&source)).unwrap().is_none());
        totals(&restored, &p, price(&p, 1427, CURRENT), 0);
        assert_eq!(paid(&restored, &p), 0);
    });
    db.close();
}
