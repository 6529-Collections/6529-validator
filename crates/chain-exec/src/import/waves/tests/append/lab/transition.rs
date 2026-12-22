//! Isolated test adapter. There is no production authority, opcode, setter
//! or wire parameter. This models one immutable, preinstalled transition.
use super::*;
use crate::typed::{AddressBinding, BoundAt, Principal};
use chain_state::state::StateView;
const AT: u64 = 600;
const TRIGGER: u64 = 870;
const EDGE: u64 = T_W + 60000;
const ROLE_SITE: u8 = 21;
const ROLE_OWNER: u8 = 22;
const ROLE_WITNESS: u8 = 23;
const ROLES: [u8; 3] = [ROLE_SITE, ROLE_OWNER, ROLE_WITNESS];

fn hash(domain: &[u8], fields: &[&[u8]]) -> B32 {
    let mut x = b"TEST-ONLY/one-cut/v1\0".to_vec();
    for part in std::iter::once(domain).chain(fields.iter().copied()) {
        x.extend_from_slice(&(part.len() as u64).to_be_bytes());
        x.extend_from_slice(part);
    }
    keccak256(&x)
}

fn seed(ids: &IdentitiesPlan) -> State {
    let (mut s, _) = seeded_as(ids, MAIN_OUT);
    for n in 1..=6 {
        let k = keys::principal(&principal(&uid(n)));
        let mut p: Principal = typed::get_present(&s, &k, "seed").unwrap();
        p.anchor = wallet(n);
        typed::put(&mut s, &k, &p).unwrap();
    }
    s
}

// Legacy authority is an independent test directory. A newly signed claim
// of ownership, role replacement or a changed controller is insufficient.
#[derive(Clone, PartialEq, Eq)]
struct Directory {
    source_revision: u64,
    wave: Uuid,
    decision: Uuid,
    controller: Uuid,
    rights: [B32; 6],
    signers: [[u8; 48]; 3],
}
impl Directory {
    fn pinned(mode: u8) -> Check<Self> {
        Self::build(mode, true)
    }
    fn build(mode: u8, signed: bool) -> Check<Self> {
        require(matches!(mode, MAIN_LIVE | MAIN_OUT))?;
        let vector = fixture(mode);
        let start = vector.manifest.len() - 384;
        let mut rights = [ZERO32; 6];
        for (role, raw) in rights.iter_mut().zip(vector.manifest[start..].chunks_exact(32)) {
            role.copy_from_slice(raw);
        }
        let n: u128 = if mode == MAIN_LIVE { 1 } else { 50 };
        Ok(Self {
            source_revision: 7,
            wave: n.to_be_bytes(),
            decision: (n + 1).to_be_bytes(),
            controller: uid(4),
            rights,
            signers: if signed { ROLES.map(|r| laboratory_key(r).sk_to_pk().to_bytes()) } else { [[0; 48]; 3] },
        })
    }
    fn digest(&self) -> B32 {
        hash(
            b"old-authority",
            &[
                &self.source_revision.to_be_bytes(),
                &self.wave,
                &self.decision,
                &self.controller,
                &self.rights.concat(),
                &self.signers.concat(),
            ],
        )
    }
    fn current(&self, s: &State) -> Check<()> {
        require(self.controller == uid(4))?;
        for n in 1..=6 {
            let who = principal(&uid(n));
            let w = wallet(n);
            let pr: Principal = typed::get_present(s, &keys::principal(&who), "actor")?;
            let bind: AddressBinding = typed::get_present(s, &keys::address_binding(&w), "binding")?;
            let back: BoundAt = typed::get_present(s, &keys::bound_at(&who, 0), "reverse")?;
            require(
                pr.status == Principal::ACTIVE
                    && pr.kind == 1
                    && pr.anchor == w
                    && pr.wallets == 1
                    && pr.merged_into == ZERO32
                    && pr.merged_from.is_empty()
                    && pr.grants == 0
                    && pr.session_keys == 0
                    && bind.principal_id == who
                    && bind.index == 0
                    && bind.via == AddressBinding::ANCHOR
                    && bind.cid == [0xc0 + n; 32]
                    && back.address == w
                    && records::exists(s, &keys::principal_address(&who, &w))?,
            )?;
        }
        Ok(())
    }
}

// Bind the protected keys, rather than fixing an unknowable entire future state.
// The prior roots actually reached belong to the receipt. Every trial also
// checks the parent module's exact dense indexes and unrelated active debits.
fn prefix_hash(s: &State, c: &Cut) -> Check<B32> {
    let mut out = Vec::new();
    let mut include = |k: Vec<u8>| -> Check<()> {
        let val = s.get(&k).map_err(|_| hold())?.ok_or_else(hold)?;
        out.extend_from_slice(&hash(b"key", &[&k, &val]));
        Ok(())
    };
    for (kind, high) in COUNTERS.into_iter().zip(c.numbers) {
        for i in 1..high {
            let k = keys::number_to_id(kind, &ZERO32, i);
            let v = records::read(s, &k)?;
            let id = v.first().and_then(Value::as_b32).ok_or_else(hold)?;
            include(k)?;
            include(keys::id_to_number(kind, &ZERO32, &id))?;
        }
    }
    include(keys::vote_scan())?;
    include(keys::tdh_day(META_DAY))?;
    for n in 1..=6 {
        let p = principal(&uid(n));
        include(keys::principal(&p))?;
        include(keys::bound_at(&p, 0))?;
        include(keys::address_binding(&wallet(n)))?;
        include(keys::principal_address(&p, &wallet(n)))?;
    }
    for i in 0..c.voter {
        let k = keys::voter_at(i);
        let row: VoterAt = typed::get_present(s, &k, "voter")?;
        include(k)?;
        let (p, d) = (row.voter, row.decision_id);
        let k = keys::voter_budget(&p, &d);
        let b: VoterBudget = typed::get_present(s, &k, "budget")?;
        include(k)?;
        require(b.active_votes <= LIMIT)?;
        for j in 0..b.active_votes {
            let k = keys::vote_at(&p, &d, j);
            let e: VoteAt = typed::get_present(s, &k, "entry")?;
            include(k)?;
            include(keys::vote(&p, &d, &e.entry_id))?;
        }
    }
    Ok(hash(b"prefix", &[&c.cursors, &out]))
}
fn effects(s: &State, p: &Prepared) -> Check<B32> {
    // State::Diff is in lexicographic key order. Include presence separately
    // so an empty byte string cannot stand for an absent record.
    let mut rows = Vec::new();
    for (key, new) in p.diff() {
        let old = s.get(key).map_err(|_| hold())?;
        let next = new.as_deref().ok_or_else(hold)?;
        rows.extend_from_slice(&hash(
            b"effect",
            &[key, &[u8::from(old.is_some())], old.as_deref().unwrap_or(&[]), next],
        ));
    }
    require(!rows.is_empty())?;
    Ok(hash(b"effects", &[&rows]))
}
fn scope(i: &Intent, prefix: B32, delta: B32) -> B32 {
    let mut adapted = i.clone();
    // Normal block traffic may move unrelated keys. Sign exact read and write
    // commitments plus before/after cursor and counters, and bind the actual
    // global roots separately in the terminal receipt.
    adapted.a.before = (ZERO32, ZERO32);
    adapted.pre.roots = (ZERO32, ZERO32);
    adapted.post.roots = (ZERO32, ZERO32);
    hash(b"scope", &[&adapted.digest(), &prefix, &delta])
}
#[derive(Clone)]
struct Package {
    release: Option<B32>,
    dir: Directory,
    mode: u8,
    network: B32,
    issued: u64,
    expires: u64,
    height: u64,
    slot: u64,
    day: u32,
    before: B32,
    cursor: B32,
    delta: B32,
    scope: B32,
    pin: B32,
    approvals: [[u8; 96]; 3],
}
impl Package {
    fn body(&self) -> B32 {
        hash(
            b"body",
            &[
                &self.dir.digest(),
                &[self.mode],
                &self.network,
                &self.issued.to_be_bytes(),
                &self.expires.to_be_bytes(),
                &self.height.to_be_bytes(),
                &self.slot.to_be_bytes(),
                &self.day.to_be_bytes(),
                &self.before,
                &self.cursor,
                &self.delta,
                &self.scope,
                &self.pin,
            ],
        )
    }
    fn digest(&self) -> B32 {
        match self.release {
            None => hash(b"sealed", &[&self.body(), &self.approvals.concat()]),
            Some(proof) => hash(b"release-only/v1", &[&self.body(), &proof]),
        }
    }
    fn challenge(&self, r: u8) -> B32 {
        hash(b"consent", &[&[r], &self.body()])
    }
    fn sign_test(&mut self) {
        self.approvals = ROLES.map(|r| laboratory_key(r).sign(&self.challenge(r), SIG_DST, &[]).to_bytes());
    }
    fn authorize(&self) -> Check<()> {
        require(
            self.release.is_none()
                && self.dir == Directory::pinned(self.mode)?
                && self.issued >= T_W
                && self.issued < self.expires
                && self.expires == EDGE
                && self.slot == TRIGGER
                && self.height == AT
                && self.day == META_DAY
                && self.network == keccak256(b"offline-fixture-only"),
        )?;
        for (j, r) in ROLES.iter().enumerate() {
            let key = PublicKey::from_bytes(&self.dir.signers[j]).map_err(|_| hold())?;
            let sig = Signature::from_bytes(&self.approvals[j]).map_err(|_| hold())?;
            require(key.verify(&self.challenge(*r), &sig))?;
        }
        Ok(())
    }
    fn proposal(s: &State, ids: &IdentitiesPlan, v: &Vector, mode: u8) -> Check<Self> {
        Self::compose(s, ids, v, mode, None)
    }
    fn compose(s: &State, ids: &IdentitiesPlan, v: &Vector, mode: u8, release: Option<B32>) -> Check<Self> {
        let dir = Directory::build(mode, release.is_none())?;
        dir.current(s)?;
        let i = preview(s, ids, v, mode)?;
        require(
            i.a.wave == dir.wave
                && i.a.decision == dir.decision
                && i.a.controller == dir.controller
                && i.a.source_roles == dir.rights
                && i.a.target_roles == dir.rights,
        )?;
        let before = prefix_hash(s, &i.pre)?;
        let staged = stage(s, &v.body, ids, &i.a, AT, |_| true)?;
        let delta = effects(s, &staged)?;
        let mut p = Self {
            release,
            dir,
            mode,
            network: i.network,
            issued: T_W + 1,
            expires: EDGE,
            height: AT,
            slot: TRIGGER,
            day: META_DAY,
            before,
            cursor: i.pre.cursors,
            delta,
            scope: scope(&i, before, delta),
            pin: v.pin,
            approvals: [[0; 96]; 3],
        };
        if release.is_none() {
            p.sign_test();
        }
        Ok(p)
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Applied = 1,
    Window = 2,
    Role = 3,
    Prefix = 4,
    Mapping = 5,
    Effect = 6,
    Missed = 7,
    Height = 8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Receipt {
    network: B32,
    manifest: B32,
    parent: Roots,
    result: Roots,
    day: u32,
    height: u64,
    slot: u64,
    at: u64,
    cursor: B32,
    reason: Reason,
    effect: B32,
}
impl Receipt {
    fn digest(&self) -> B32 {
        hash(
            b"receipt",
            &[
                &self.network,
                &self.manifest,
                &self.parent.0,
                &self.parent.1,
                &self.result.0,
                &self.result.1,
                &self.day.to_be_bytes(),
                &self.height.to_be_bytes(),
                &self.slot.to_be_bytes(),
                &self.at.to_be_bytes(),
                &self.cursor,
                &[self.reason as u8],
                &self.effect,
            ],
        )
    }
}

// This whole wrapper is a unit-test sidecar. A live design would need an
// atomic consensus receipt in reserved state alongside the accepted diff.
struct Installed {
    plan: Package,
    vector: Vector,
    commitment: B32,
    receipt: Option<Receipt>,
}
impl Installed {
    fn install(approved: B32, plan: Package, v: Vector, dry: &State, ids: &IdentitiesPlan) -> Check<Self> {
        require(approved == plan.digest())?;
        plan.authorize()?;
        let machine = Self { plan, vector: v, commitment: approved, receipt: None };
        machine.inspect(dry, ids).map_err(|_| hold())?;
        Ok(machine)
    }
    fn inspect(&self, s: &State, ids: &IdentitiesPlan) -> Result<Prepared, Reason> {
        let b = &self.plan;
        b.dir.current(s).map_err(|_| Reason::Role)?;
        let pre = cut(s, b.day).map_err(|_| Reason::Prefix)?;
        let prefix = prefix_hash(s, &pre).map_err(|_| Reason::Prefix)?;
        if prefix != b.before || pre.cursors != b.cursor {
            return Err(Reason::Prefix);
        }
        let i = preview(s, ids, &self.vector, b.mode).map_err(|_| Reason::Mapping)?;
        if i.a.controller != b.dir.controller
            || i.a.wave != b.dir.wave
            || i.a.decision != b.dir.decision
            || i.a.source_roles != b.dir.rights
            || i.a.target_roles != b.dir.rights
            || i.network != b.network
            || b.pin != i.stamp
            || i.a.freeze_ms != T_W
        {
            return Err(Reason::Role);
        }
        let p = stage(s, &self.vector.body, ids, &i.a, b.height, |_| true).map_err(|_| Reason::Mapping)?;
        let delta = effects(s, &p).map_err(|_| Reason::Effect)?;
        if p.roots() != i.post.roots || delta != b.delta || scope(&i, prefix, delta) != b.scope {
            return Err(Reason::Effect);
        }
        Ok(p)
    }
    fn step(&mut self, s: &mut State, ids: &IdentitiesPlan, height: u64, slot: u64, now: u64) -> Option<Receipt> {
        if self.receipt.is_some() || slot < self.plan.slot {
            return self.receipt;
        }
        let b = &self.plan;
        let parent = s.roots();
        let result = if slot != b.slot {
            Err(Reason::Missed)
        } else if height != b.height {
            Err(Reason::Height)
        } else if now < b.issued || now >= b.expires || now / DAY != u64::from(b.day) {
            Err(Reason::Window)
        } else {
            self.inspect(s, ids)
        };
        let reason = match result {
            Err(r) => r,
            Ok(p) => {
                // No fallible business step follows the single atomic commit.
                if s.commit(p).is_ok() {
                    Reason::Applied
                } else {
                    Reason::Effect
                }
            }
        };
        let receipt = Receipt {
            network: b.network,
            manifest: self.commitment,
            parent,
            result: s.roots(),
            day: b.day,
            slot: b.slot,
            height,
            at: slot,
            cursor: b.cursor,
            reason,
            effect: if reason == Reason::Applied { b.delta } else { hash(b"effects", &[&[]]) },
        };
        self.receipt = Some(receipt);
        self.receipt
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Site {
    Fenced,
    RestoreAfterDrain,
    NetworkOnly,
}
fn route(finalized: Option<B32>, r: Option<&Receipt>, manifest: B32, accepted: Option<bool>, drained: bool) -> Site {
    match (finalized, r) {
        (Some(pin), Some(x)) if x.manifest == manifest && x.digest() == pin && drained => {
            if x.reason == Reason::Applied {
                Site::NetworkOnly
            } else if accepted == Some(false) && x.parent == x.result && x.effect == hash(b"effects", &[&[]]) {
                Site::RestoreAfterDrain
            } else {
                Site::Fenced
            }
        }
        _ => Site::Fenced,
    }
}

fn setup(s: &State, ids: &IdentitiesPlan, mode: u8) -> Installed {
    let v = fixture(mode);
    let b = Package::proposal(s, ids, &v, mode).unwrap();
    Installed::install(b.digest(), b, v, s, ids).unwrap()
}

#[test]
fn advance_and_replay() {
    for mode in [MAIN_OUT, MAIN_LIVE] {
        let ids = identities_plan();
        let prior = seed(&ids);
        let mut a = setup(&prior, &ids, mode);
        let mut b = setup(&prior, &ids, mode);
        let mut x = prior.fork();
        let mut y = prior.fork();
        let before = x.roots();
        assert!(a.step(&mut x, &ids, AT, TRIGGER - 1, T_W).is_none());
        assert_eq!(before, x.roots());
        let r = a.step(&mut x, &ids, AT, TRIGGER, T_W + 5).unwrap();
        assert_eq!(r.reason, Reason::Applied);
        assert_eq!(r.effect, a.plan.delta);
        assert_ne!(r.parent, r.result);
        assert_eq!(b.step(&mut y, &ids, AT, TRIGGER, T_W + 5), Some(r));
        assert_eq!(x.entries().unwrap(), y.entries().unwrap());
        assert_eq!(cursor(&x).unwrap(), cursor(&prior).unwrap());
        assert_eq!(ids::cursor(&x).unwrap(), ids::cursor(&prior).unwrap());
        oldvote(&x);
        let after = x.roots();
        assert_eq!(a.step(&mut x, &ids, AT, TRIGGER + 1, EDGE + 1000), Some(r));
        assert_eq!(after, x.roots());
        assert_eq!(route(Some(r.digest()), Some(&r), r.manifest, Some(true), true), Site::NetworkOnly);
        assert_eq!(route(None, Some(&r), r.manifest, Some(false), true), Site::Fenced);
        assert_eq!(route(Some(r.digest()), Some(&r), r.manifest, Some(false), false), Site::Fenced);
        assert_eq!(route(Some(r.digest()), Some(&r), ZERO32, Some(false), true), Site::Fenced);
        // Unrelated writes must not bind the worldwide state in advance.
        let mut background = prior.fork();
        let key = keys::principal(&[0xe7; 32]);
        typed::put(&mut background, &key, &Principal { status: 1, kind: 1, ..Principal::default() }).unwrap();
        let bg = background.roots();
        let mut c = setup(&prior, &ids, mode);
        let other = c.step(&mut background, &ids, AT, TRIGGER, T_W + 5).unwrap();
        assert_eq!(other.parent, bg);
        assert_ne!(other.result, r.result);
        assert_eq!(other.effect, r.effect);
        assert_eq!(other.reason, Reason::Applied);
        assert_ne!(other.digest(), r.digest());
        assert!(records::exists(&background, &key).unwrap());
    }
}
#[test]
fn reject_install() {
    let ids = identities_plan();
    let s = seed(&ids);
    let p = Package::proposal(&s, &ids, &fixture(MAIN_LIVE), MAIN_LIVE).unwrap();
    let original = s.roots();
    for n in 0..20 {
        let mut b = p.clone();
        let mut v = fixture(MAIN_LIVE);
        match n {
            0 => b.approvals[0][0] ^= 1,
            1 => b.approvals.swap(0, 1),
            2 => b.dir.source_revision += 1,
            3 => b.dir.controller = uid(5),
            4 => b.dir.signers[1] = b.dir.signers[2],
            5 => b.issued = T_W - 1,
            6 => b.expires += 1,
            7 => b.day += 1,
            8 => b.slot += 1,
            9 => b.network[0] ^= 1,
            10 => b.delta[0] ^= 1,
            11 => b.scope[0] ^= 1,
            12 => b.dir.rights.swap(0, 1),
            13 => v.body.clear(),
            14 => v.manifest[8] ^= 1,
            15 => b.dir.wave[0] ^= 1,
            16 => b.dir.decision[0] ^= 1,
            18 => b.height += 1,
            17 => b.approvals[1] = p.approvals[0],
            _ => b.approvals[1] = laboratory_key(0).sign(&b.challenge(ROLE_OWNER), SIG_DST, &[]).to_bytes(),
        }
        // A complete new set of lab attestations cannot replace the old
        // entitlement directory, approved scope or the frozen payload.
        if (2..17).contains(&n) {
            b.sign_test();
        }
        assert!(Installed::install(b.digest(), b, v, &s, &ids).is_err());
        assert_eq!(s.roots(), original);
    }
    assert!(Installed::install(ZERO32, p, fixture(MAIN_LIVE), &s, &ids).is_err());
}
#[test]
fn terminal_no_op() {
    let ids = identities_plan();
    let initial = seed(&ids);
    for n in 0..8 {
        let mut a = setup(&initial, &ids, MAIN_LIVE);
        let mut s = initial.fork();
        let (slot, now, want) = match n {
            0 => (TRIGGER, T_W, Reason::Window),
            1 => (TRIGGER, EDGE, Reason::Window),
            2 => (TRIGGER + 1, T_W + 1, Reason::Missed),
            3 => {
                let k = keys::principal(&principal(&uid(4)));
                let mut p: Principal = typed::get_present(&s, &k, "missing").unwrap();
                p.status = Principal::HELD;
                typed::put(&mut s, &k, &p).unwrap();
                (TRIGGER, T_W + 1, Reason::Role)
            }
            4 => {
                let k = keys::address_binding(&wallet(5));
                let mut w: AddressBinding = typed::get_present(&s, &k, "missing").unwrap();
                w.principal_id = principal(&uid(6));
                typed::put(&mut s, &k, &w).unwrap();
                (TRIGGER, T_W + 1, Reason::Role)
            }
            5 => {
                let mut old = cursor(&s).unwrap().unwrap();
                old.done_height += 1;
                Waves.put_cursor(&mut s, &old).unwrap();
                (TRIGGER, T_W + 1, Reason::Prefix)
            }
            6 => {
                let k = keys::vote_scan();
                let mut scan: VoteScan = typed::get_present(&s, &k, "missing").unwrap();
                scan.scanning = 1;
                typed::put(&mut s, &k, &scan).unwrap();
                (TRIGGER, T_W + 1, Reason::Prefix)
            }
            _ => {
                let k = keys::voter_budget(&principal(&uid(4)), &legacy_object_id(&uid(0x41), OBJ_DECISION));
                let mut budget: VoterBudget = typed::get_present(&s, &k, "missing").unwrap();
                budget.walked_height += 1;
                typed::put(&mut s, &k, &budget).unwrap();
                (TRIGGER, T_W + 1, Reason::Prefix)
            }
        };
        let before = s.entries().unwrap();
        let r = a.step(&mut s, &ids, AT, slot, now).unwrap();
        assert_eq!(r.reason, want);
        assert_eq!(r.parent, r.result);
        assert_eq!(s.entries().unwrap(), before);
        assert_eq!(route(Some(r.digest()), Some(&r), r.manifest, Some(false), true), Site::RestoreAfterDrain);
        for accepted in [Some(true), None] {
            assert_eq!(route(Some(r.digest()), Some(&r), r.manifest, accepted, true), Site::Fenced);
        }
        // Restoring ideal conditions cannot resurrect a spent slot.
        let mut repaired = initial.fork();
        assert_eq!(a.step(&mut repaired, &ids, AT, TRIGGER + 2, T_W + 10), Some(r));
        assert_eq!(initial.roots(), repaired.roots());
        // Ordinary unrelated work remains possible after a refusal.
        let k = keys::principal(&[0xe8; 32]);
        typed::put(&mut s, &k, &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        assert_eq!(a.step(&mut s, &ids, AT, TRIGGER + 3, EDGE), Some(r));
        assert!(records::exists(&s, &k).unwrap());
    }
}

mod durable;

mod release;
