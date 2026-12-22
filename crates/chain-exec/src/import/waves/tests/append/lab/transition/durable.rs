//! Single atomic diff in the real FileStore, under an isolated test-only key.
//! No extension of the family registry or production consensus behavior.
use super::*;
use chain_state::state::Diff;
use chain_state::{store::FileStore, TreeProof};
use std::fs;
use std::path::PathBuf;

const MARK: &[u8] = b"\xff\xffTEST-ONLY/one-wave-cut";
const FORMAT: [u8; 4] = [255, 255, 0, 2];
const SIZE: usize = 289;
fn marker(r: &Receipt) -> Vec<u8> {
    let mut value = Vec::with_capacity(SIZE);
    value.extend_from_slice(&FORMAT);
    for field in [r.network, r.manifest, r.parent.0, r.parent.1, r.result.0, r.result.1] {
        value.extend_from_slice(&field);
    }
    value.extend_from_slice(&r.day.to_be_bytes());
    value.extend_from_slice(&r.slot.to_be_bytes());
    value.extend_from_slice(&r.at.to_be_bytes());
    value.extend_from_slice(&r.cursor);
    value.extend_from_slice(&r.height.to_be_bytes());
    value.push(r.reason as u8);
    value.extend_from_slice(&r.effect);
    value
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Check<[u8; N]> {
    require(bytes.len() >= N)?;
    let (head, rest) = bytes.split_at(N);
    *bytes = rest;
    head.try_into().map_err(|_| hold())
}
fn decode(raw: &[u8], app: &Installed) -> Check<Receipt> {
    let mut b = raw;
    require(b.len() == SIZE && take::<4>(&mut b)? == FORMAT)?;
    let r = Receipt {
        network: take(&mut b)?,
        manifest: take(&mut b)?,
        parent: (take(&mut b)?, take(&mut b)?),
        result: (take(&mut b)?, take(&mut b)?),
        day: u32::from_be_bytes(take(&mut b)?),
        slot: u64::from_be_bytes(take(&mut b)?),
        at: u64::from_be_bytes(take(&mut b)?),
        cursor: take(&mut b)?,
        height: u64::from_be_bytes(take(&mut b)?),
        reason: match take::<1>(&mut b)?[0] {
            1 => Reason::Applied,
            2 => Reason::Window,
            3 => Reason::Role,
            4 => Reason::Prefix,
            5 => Reason::Mapping,
            6 => Reason::Effect,
            7 => Reason::Missed,
            8 => Reason::Height,
            _ => return Err(hold()),
        },
        effect: take(&mut b)?,
    };
    let plan = &app.plan;
    require(
        b.is_empty()
            && marker(&r) == raw
            && r.manifest == app.commitment
            && app.commitment == plan.digest()
            && r.network == plan.network
            && r.day == plan.day
            && r.at >= plan.slot
            && r.height > 0
            && (r.reason == Reason::Missed) == (r.at > plan.slot)
            && (r.reason == Reason::Height) == (r.at == plan.slot && r.height != plan.height)
            && r.slot == plan.slot
            && r.cursor == plan.cursor
            && r.result.1 == r.parent.1,
    )?;
    match r.reason {
        Reason::Applied => require(r.effect == plan.delta && r.result.0 != r.parent.0)?,
        _ => require(r.effect == hash(b"effects", &[&[]]) && r.result == r.parent)?,
    }
    Ok(r)
}

// Caller pins block height, parent slot and both roots to an independently accepted checkpoint.
// Never accept a syntactically valid receipt or self-reported digest on trust.
fn recover(db: &FileStore, app: &Installed, height: u64, roots: Roots, head_slot: u64) -> Check<Option<Receipt>> {
    require(db.height() == Some(height) && db.state().roots() == roots)?;
    let proof = db.state().prove(MARK).map_err(|_| hold())?;
    let wire = TreeProof::decode(&proof.encode()).ok_or_else(hold)?;
    require(wire.state_key == MARK && wire.root == 1 && wire.verify(&roots.0).is_ok())?;
    match wire.value {
        Some(v) => {
            let r = decode(&v, app)?;
            require(
                height >= r.height
                    && head_slot >= r.at
                    && (height == r.height) == (head_slot == r.at)
                    && height - r.height <= head_slot - r.at,
            )?;
            Ok(Some(r))
        }
        None => {
            require(head_slot < app.plan.slot)?;
            Ok(None)
        }
    }
}

enum Step {
    Waiting,
    Spent(Receipt),
    Publish(Receipt, Prepared),
}
fn plan_block(
    db: &FileStore,
    app: &Installed,
    ids: &IdentitiesPlan,
    (height, roots): (u64, Roots),
    head_slot: u64,
    slot: u64,
    now: u64,
) -> Check<Step> {
    require(slot > head_slot)?;
    if let Some(r) = recover(db, app, height, roots, head_slot)? {
        return Ok(Step::Spent(r));
    }
    // Absence after crossing the trigger is a recovery fault, never a late try.
    let b = &app.plan;
    if slot < b.slot {
        return Ok(Step::Waiting);
    }
    let next = height.checked_add(1).ok_or_else(hold)?;
    require(!db.state().is_witness())?;
    let state = db.state();
    let outcome = if slot > b.slot {
        Err(Reason::Missed)
    } else if next != b.height {
        Err(Reason::Height)
    } else if now < b.issued || now >= b.expires || now / DAY != u64::from(b.day) {
        Err(Reason::Window)
    } else {
        app.inspect(state, ids)
    };
    let (reason, result, effect, mut diff) = match outcome {
        Err(why) => (why, roots, hash(b"effects", &[&[]]), Diff::new()),
        Ok(p) => {
            require(state.is_base_of(&p) && effects(state, &p)? == b.delta)?;
            (Reason::Applied, p.roots(), b.delta, p.into_diff())
        }
    };
    let receipt = Receipt {
        network: b.network,
        manifest: app.commitment,
        parent: roots,
        result,
        day: b.day,
        height: next,
        slot: b.slot,
        at: slot,
        cursor: b.cursor,
        reason,
        effect,
    };
    let encoded = marker(&receipt);
    require(decode(&encoded, app)? == receipt)?;
    require(diff.insert(MARK.to_vec(), Some(encoded)).is_none())?;
    // One append_record plus sync through FileStore::commit_prepared. Receipt.result
    // is the business root prior to adding the marker, avoiding a cyclic hash.
    let prepared = state.prepare(diff).map_err(|_| hold())?;
    require(prepared.roots().1 == roots.1 && prepared.roots().0 != result.0)?;
    Ok(Step::Publish(receipt, prepared))
}
fn publish(db: &mut FileStore, r: &Receipt, p: Prepared) -> Check<Roots> {
    require(
        db.state().roots() == r.parent
            && db.height().and_then(|n| n.checked_add(1)) == Some(r.height)
            && p.diff().get(MARK) == Some(&Some(marker(r))),
    )?;
    // Refuse attaching an authentic receipt to an altered or partial update.
    let mut business = p.diff().clone();
    require(business.remove(MARK) == Some(Some(marker(r))))?;
    let has_effect = !business.is_empty();
    let candidate = db.state().prepare(business).map_err(|_| hold())?;
    require(candidate.roots() == r.result && has_effect == (r.reason == Reason::Applied))?;
    if has_effect {
        require(effects(db.state(), &candidate)? == r.effect)?;
    }
    let out = p.roots();
    db.commit_prepared(r.height, p).map_err(|_| hold())?;
    require(db.state().roots() == out && db.height() == Some(r.height))?;
    Ok(out)
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let base = PathBuf::from(std::env::var_os("WAVE_RECEIPT_TMPDIR").expect("missing private scratch"));
        assert!(base.is_absolute() && base.is_dir());
        let root = base.canonicalize().unwrap();
        assert!(root.parent().is_some());
        let dir = root.join(format!("wave-lab-{}-{name}", std::process::id()));
        assert_eq!(dir.parent(), Some(root.as_path()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn open(&self) -> FileStore {
        FileStore::open(&self.0).unwrap()
    }
    fn seeded(&self, s: &State) -> FileStore {
        let mut db = self.open();
        let diff: Diff = s.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
        db.commit(AT - 1, &diff).unwrap();
        assert_eq!(db.state().roots(), s.roots());
        db
    }
    fn log(&self) -> PathBuf {
        self.0.join("state-0000000000000000.log")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Only flat files of the fresh test directory we exclusively created.
        for e in fs::read_dir(&self.0).unwrap() {
            let entry = e.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            fs::remove_file(entry.path()).unwrap();
        }
        fs::remove_dir(&self.0).unwrap();
    }
}
fn expect_new(db: &FileStore, a: &Installed, ids: &IdentitiesPlan, roots: Roots, now: u64) -> (Receipt, Prepared) {
    match plan_block(db, a, ids, (AT - 1, roots), TRIGGER - 3, TRIGGER, now).unwrap() {
        Step::Publish(r, p) => (r, p),
        Step::Waiting => panic!("early"),
        Step::Spent(_) => panic!("unexpected preexisting marker"),
    }
}
fn assert_spent(db: &FileStore, a: &Installed, ids: &IdentitiesPlan, height: u64, roots: Roots, r: Receipt) {
    match plan_block(db, a, ids, (height, roots), r.at + (height - r.height), r.at + (height - r.height) + 1, EDGE + 1)
        .unwrap()
    {
        Step::Waiting => panic!("early"),
        Step::Spent(old) => assert_eq!(old, r),
        Step::Publish(_, _) => panic!("replayed cut"),
    }
}
fn run(mode: u8, decline: bool, label: &str) {
    run_mode(mode, decline, label, setup)
}
fn run_mode(mode: u8, decline: bool, label: &str, make: fn(&State, &IdentitiesPlan, u8) -> Installed) {
    let ids = identities_plan();
    let dry = seed(&ids);
    let app = make(&dry, &ids, mode);
    let mut state = dry.fork();
    if decline {
        let k = keys::principal(&principal(&uid(4)));
        let mut p: Principal = typed::get_present(&state, &k, "owner").unwrap();
        p.status = Principal::HELD;
        typed::put(&mut state, &k, &p).unwrap();
    }
    let prior = state.roots();
    let dir = Scratch::new(label);
    let db = dir.seeded(&state);
    let now = T_W + 1;
    let (r, p) = expect_new(&db, &app, &ids, prior, now);
    assert_eq!(r.reason, if decline { Reason::Role } else { Reason::Applied });
    assert_eq!(db.state().roots(), prior);
    let final_roots = p.roots();
    let expected = p.diff().clone();
    assert_eq!(expected.len() == 1, decline);
    let mut business = expected.clone();
    assert_eq!(business.remove(MARK), Some(Some(marker(&r))));
    let rebuilt = state.prepare(business).unwrap();
    assert_eq!(rebuilt.roots(), r.result);
    if !decline {
        assert_eq!(effects(&state, &rebuilt).unwrap(), r.effect);
    }
    // Simulate interruption before publication and regenerate from sealed bytes.
    drop(p);
    drop(db);
    let mut db = dir.open();
    assert_eq!(recover(&db, &app, AT - 1, prior, TRIGGER - 3).unwrap(), None);
    let (again, p) = expect_new(&db, &app, &ids, prior, now);
    assert_eq!(r, again);
    assert_eq!(p.diff(), &expected);
    assert_eq!(publish(&mut db, &r, p).unwrap(), final_roots);
    // Simulate lost acknowledgement. No sidecar or process-local receipt.
    drop(db);
    drop(app);
    let other = make(&dry, &ids, mode);
    let mut db = dir.open();
    assert_eq!(db.cut_bytes(), 0);
    assert_spent(&db, &other, &ids, AT, final_roots, r);
    assert!(recover(&db, &other, AT, r.result, TRIGGER).is_err());
    assert!(recover(&db, &other, AT, (final_roots.0, ZERO32), TRIGGER).is_err());
    let mut proof = db.state().prove(MARK).unwrap();
    proof.value.as_mut().unwrap()[20] ^= 1;
    assert!(proof.verify(&final_roots.0).is_err());
    let mut reference = state.fork();
    reference.apply(&expected).unwrap();
    assert_eq!(db.state().entries().unwrap(), reference.entries().unwrap());
    oldvote(db.state());
    db.compact().unwrap();
    drop(db);
    let mut db = dir.open();
    assert_spent(&db, &other, &ids, AT, final_roots, r);
    let mut later = Diff::new();
    later.insert(b"\xff\xffTEST-ONLY/unrelated".to_vec(), Some(FORMAT.to_vec()));
    db.commit(AT + 1, &later).unwrap();
    let later_roots = db.state().roots();
    drop(db);
    let db = dir.open();
    assert_spent(&db, &other, &ids, AT + 1, later_roots, r);
    assert_eq!(
        route(Some(r.digest()), Some(&r), other.commitment, Some(false), true),
        if decline { Site::RestoreAfterDrain } else { Site::NetworkOnly }
    );
}
#[test]
#[ignore = "requires isolated WAVE_RECEIPT_TMPDIR"]
fn commit_and_reopen() {
    run(MAIN_LIVE, false, "live");
    run(MAIN_OUT, false, "ordinary");
    run(MAIN_LIVE, true, "refusal");
}
#[test]
#[ignore = "requires isolated WAVE_RECEIPT_TMPDIR"]
fn torn_frame() {
    let ids = identities_plan();
    let s = seed(&ids);
    let app = setup(&s, &ids, MAIN_LIVE);
    let dir = Scratch::new("complete");
    let mut db = dir.seeded(&s);
    let before = fs::metadata(dir.log()).unwrap().len() as usize;
    let (r, p) = expect_new(&db, &app, &ids, s.roots(), T_W + 3);
    let target = publish(&mut db, &r, p).unwrap();
    drop(db);
    let bytes = fs::read(dir.log()).unwrap();
    let len = bytes.len() - before;
    assert!(len > SIZE && bytes.len() < 2 * 1024 * 1024);
    for span in [1, len / 2, len - 1] {
        let short = Scratch::new(&format!("torn-{span}"));
        // Only reconstruct an incomplete final frame in a separate scratch store.
        fs::write(short.log(), &bytes[..before + span]).unwrap();
        let mut db = short.open();
        assert_eq!(db.cut_bytes(), span as u64);
        assert_eq!(db.state().entries().unwrap(), s.entries().unwrap());
        assert!(recover(&db, &app, AT, target, TRIGGER).is_err());
        // Upstream replay supplies the original complete block under both pins.
        let (same, p) = expect_new(&db, &app, &ids, s.roots(), T_W + 3);
        assert_eq!(r, same);
        assert_eq!(p.roots(), target);
        publish(&mut db, &r, p).unwrap();
        drop(db);
        let db = short.open();
        assert_spent(&db, &app, &ids, AT, target, r);
    }
}
#[test]
#[ignore = "requires isolated WAVE_RECEIPT_TMPDIR"]
fn refuse_conflicts() {
    independent_clocks();
    let ids = identities_plan();
    let s = seed(&ids);
    let app = setup(&s, &ids, MAIN_LIVE);
    let dir = Scratch::new("collision");
    let mut db = dir.seeded(&s);
    let (r, p) = expect_new(&db, &app, &ids, s.roots(), T_W + 5);
    for i in [0, 3, 4, 36, 196, 200, 208, 216, 248, 256, 257] {
        let mut v = marker(&r);
        v[i] ^= 128;
        assert!(decode(&v, &app).is_err());
    }
    assert!(decode(&marker(&r)[..SIZE - 1], &app).is_err());
    let foreign = setup(&s, &ids, MAIN_OUT);
    assert!(decode(&marker(&r), &foreign).is_err());
    let mut fake = Diff::new();
    fake.insert(MARK.to_vec(), Some(marker(&r)));
    let omitted = db.state().prepare(fake).unwrap();
    assert!(publish(&mut db, &r, omitted).is_err());
    assert_eq!(db.state().roots(), s.roots());
    let mut conflict = Diff::new();
    conflict.insert(MARK.to_vec(), Some(FORMAT.to_vec()));
    db.commit(AT, &conflict).unwrap();
    assert!(publish(&mut db, &r, p).is_err());
    let roots = db.state().roots();
    assert!(recover(&db, &app, AT, roots, TRIGGER).is_err());
    assert!(plan_block(&db, &app, &ids, (AT, roots), TRIGGER, TRIGGER + 1, T_W + 4).is_err());
    assert_eq!(db.state().roots(), roots);
    let absent = Scratch::new("missing");
    let mut other = absent.seeded(&s);
    other.commit(AT, &Diff::new()).unwrap();
    assert!(recover(&other, &app, AT, s.roots(), TRIGGER).is_err());
}

fn independent_clocks() {
    let ids = identities_plan();
    let s = seed(&ids);
    let app = setup(&s, &ids, MAIN_LIVE);
    let base: Diff = s.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    let dir = Scratch::new("early");
    let db = dir.seeded(&s);
    // Entering the signed height cannot dispatch the transition early.
    for observed in [AT, TRIGGER - 1] {
        assert!(matches!(
            plan_block(&db, &app, &ids, (AT - 1, s.roots()), observed - 1, observed, T_W + 1),
            Ok(Step::Waiting)
        ));
    }
    for (head, observed) in [(TRIGGER, TRIGGER + 1), (TRIGGER - 1, TRIGGER - 1), (TRIGGER - 1, AT)] {
        assert!(plan_block(&db, &app, &ids, (AT - 1, s.roots()), head, observed, T_W + 1).is_err());
    }
    assert_eq!(db.state().roots(), s.roots());
    for (name, h, observed, why) in [
        ("miss", AT - 1, TRIGGER + 1, Reason::Missed),
        ("skip", AT - 2, TRIGGER + 10, Reason::Missed),
        ("short", AT - 2, TRIGGER, Reason::Height),
        ("long", AT, TRIGGER, Reason::Height),
    ] {
        let d = Scratch::new(name);
        let mut db = d.open();
        db.commit(h, &base).unwrap();
        let Step::Publish(r, p) = plan_block(&db, &app, &ids, (h, s.roots()), TRIGGER - 3, observed, T_W + 1).unwrap()
        else {
            panic!("terminal refusal missing")
        };
        assert_eq!(r.reason, why);
        assert_eq!((r.height, r.slot, r.at), (h + 1, TRIGGER, observed));
        assert_eq!(p.diff().len(), 1);
        assert_eq!(r.result, s.roots());
        let roots = publish(&mut db, &r, p).unwrap();
        drop(db);
        let db = d.open();
        assert_spent(&db, &app, &ids, h + 1, roots, r);
        assert!(recover(&db, &app, h + 1, roots, observed - 1).is_err());
        assert!(recover(&db, &app, h + 1, roots, observed + 1).is_err());
        oldvote(db.state());
    }
}

#[test]
#[ignore = "requires isolated WAVE_RECEIPT_TMPDIR"]
fn released_recovery() {
    run_mode(MAIN_LIVE, false, "released-live", super::release::installed);
    run_mode(MAIN_OUT, false, "released-ordinary", super::release::installed);
    run_mode(MAIN_LIVE, true, "released-stale", super::release::installed);
}
