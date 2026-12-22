//! P61 1.15's stateful vectors (`vectors-waves.json` in
//! the reference draft A, made by `vectors_waves.py` from `waves.py`;
//! the fixture manifest pins the copy). Each carries the records it starts from
//! (`start`: family, key, value) and the TDH day's leaves its caps read
//! (`leaves`), so it runs here without the waves import:
//!
//! - `membership`: isMember over the imported groups, each test's reads in
//!   order and their work, 3,700 RU a read.
//! - `membershipWorst`: isMember at its most reads, 68, isManager 69 and
//!   isModerator 70, each in order.
//! - `operations`: 1.15's operations in order on one state, each case from
//!   where the one before left it: its result, and the reads the reference
//!   records, in order among the handler's own. The handler reads more than
//!   the reference records (the Principal behind `wallets(p)`, the day's
//!   Meta and TdhDay behind `cap(p)`, a number's counters), so its reads
//!   hold the reference's as a subsequence.
//! - `waveRep`: a wave rating's records after RATING_SET (state matter 3).
//! - `ratingScanWaves`: a scan reaching matter 3 cuts a wave rating to its
//!   rater's cap; its work and its records after.
//!
//! The bodies are the generator's (`vectors_waves.py` `op_vectors`), rebuilt
//! here as `waves_vectors.rs` in chain-tx rebuilds the step-6 ones.

use std::cell::RefCell;

use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{self, Meta, TdhDay, Wave};
use chain_exec::waves::{Manage, Reader};
use chain_exec::{Block, EntryOrdinal, Fail, Params, Signer};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{Entries, StateError, StateScan, StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::{self, kind};
use chain_tx::ops::RatingSet;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{self as wo, role, Clause, GroupRef};
use serde_json::Value as Json;

/// The generator's clock and height (`vectors_waves.py` NOW, HEIGHT).
const NOW: u64 = 1_764_115_200_000;
const HEIGHT: u64 = 1_000;
/// Rule version 7's read price.
const READ: u64 = 3_700;
/// The TDH day the leaves are held for; the vectors name none.
const DAY: u32 = 9;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-waves.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap()
}

/// The generator's ids: `uuid(i)`, profile i's principal `P[i - 1]`, an
/// imported object's `derived(uuid, kind)`.
fn uuid(i: u8) -> [u8; 16] {
    [0x10 + i; 16]
}

fn p(i: u8) -> B32 {
    ids::legacy_object_id(&uuid(i + 1), kind::PRINCIPAL)
}

fn derived(i: u8, object_kind: u16) -> B32 {
    ids::legacy_object_id(&uuid(i), object_kind)
}

/// The state a vector starts from: its records as they are, each under the
/// family its name gives, and the leaves held for `DAY` with `Meta` and
/// `TdhDay` naming them, so `cap(p)` reads them.
fn world(v: &Json) -> (State, HeldLists) {
    let mut st = State::new();
    for r in v["start"].as_array().unwrap() {
        let key = bytes(&r[1]);
        let fam = records::family(keys::family_of(&key).unwrap()).unwrap();
        assert_eq!(fam.name, s(&r[0]), "{}", s(&r[1]));
        assert!(fam.name != "Meta" && fam.name != "TdhDay", "a start that names its own TDH day");
        st.set(&key, bytes(&r[2])).unwrap();
    }
    let mut lists = HeldLists::new();
    let leaves: Vec<TdhLeaf> = v["leaves"]
        .as_array()
        .map(|ls| {
            ls.iter()
                .map(|l| TdhLeaf {
                    wallet: bytes(&l[0]).try_into().unwrap(),
                    cid: b32(&l[1]),
                    wallet_tdh: u(&l[2]),
                    identity_tdh: u(&l[3]),
                    wallet_count: u(&l[4]) as u8,
                })
                .collect()
        })
        .unwrap_or_default();
    let n = leaves.len() as u32;
    let (wallet_root, changes_root) = lists.insert(DAY, leaves, vec![]).unwrap();
    typed::put(&mut st, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    typed::put(
        &mut st,
        &keys::tdh_day(DAY),
        &TdhDay { wallet_root, wallet_count: n, changes_root, ..TdhDay::default() },
    )
    .unwrap();
    (st, lists)
}

/// A key as the vectors name it: [family name, key hex].
fn named(key: &[u8]) -> (String, String) {
    (records::family(keys::family_of(key).unwrap()).unwrap().name.to_string(), hex(key))
}

fn want_reads(j: &Json) -> Vec<(String, String)> {
    j.as_array().unwrap().iter().map(|r| (s(&r[0]).to_string(), s(&r[1]).to_string())).collect()
}

fn reads_of(r: &Reader<'_>) -> Vec<(String, String)> {
    r.reads.iter().map(Vec::as_slice).map(named).collect()
}

/// The records of the families `names` in `st`, ascending by key, as the
/// vectors list them.
fn family_records(st: &State, names: &[&str]) -> Vec<(String, String, String)> {
    let mut out: Vec<(Vec<u8>, String, String, String)> = Vec::new();
    for d in records::families().iter().filter(|d| names.contains(&d.name)) {
        for (k, v) in st.range(&d.id.to_be_bytes(), None, usize::MAX).unwrap() {
            out.push((k.clone(), d.name.to_string(), hex(&k), hex(&v)));
        }
    }
    out.sort();
    out.into_iter().map(|(_, n, k, v)| (n, k, v)).collect()
}

fn want_records(j: &Json) -> Vec<(String, String, String)> {
    j.as_array().unwrap().iter().map(|r| (s(&r[0]).to_string(), s(&r[1]).to_string(), s(&r[2]).to_string())).collect()
}

#[test]
fn membership() {
    let v = &file()["membership"];
    let (st, lists) = world(v);
    let mut ran = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        let m = Meter::unlimited();
        if name == "zeroGroup" {
            // A zero GroupRef: everyone, nobody as an admin group, no read.
            let mut r = Reader::for_principal(p(3), NOW, READ, &lists, &m);
            assert_eq!(r.is_member(&st, &GroupRef::default(), false), Ok(c["member"].as_bool().unwrap()));
            assert_eq!(r.is_member(&st, &GroupRef::default(), true), Ok(c["adminMember"].as_bool().unwrap()));
            assert_eq!(reads_of(&r), want_reads(&c["reads"]));
            ran += 1;
            continue;
        }
        let g = GroupRef { group_id: b32(&c["group"]), version: 0 };
        let mut r = Reader::for_principal(b32(&c["principal"]), NOW, READ, &lists, &m);
        assert_eq!(r.is_member(&st, &g, false), Ok(c["member"].as_bool().unwrap()), "{name}");
        assert_eq!(reads_of(&r), want_reads(&c["reads"]), "{name}: the reads, in order");
        assert_eq!(m.op_work(), u(&c["ru"]), "{name}: a read each");
        ran += 1;
    }
    // storedListByPrincipal (the reference) is the
    // eighth.
    assert_eq!(ran, 8);
}

/// 1.15's "At most": isMember 68 reads (Group, GroupDef, 16 wallets, 17 for
/// each stored list, one for each of 16 clauses), isManager 69 (its ADMIN
/// grant first), isModerator 70 (its MODERATOR grant last), which step 9's
/// admission counts (`chain_tx::work`).
#[test]
fn membership_at_its_most_reads() {
    let v = &file()["membershipWorst"];
    let (st, lists) = world(v);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    // Group uuid 0x40 holds for p; 0x42 is the same but its last clause.
    let admins = |g: u8| Wave {
        controller: p(0),
        admin_group: GroupRef { group_id: derived(g, kind::GROUP), version: 0 },
        ..Wave::default()
    };
    for (c, want_n) in cases.iter().zip([68, 69, 70]) {
        let name = s(&c["name"]);
        let who = b32(&c["principal"]);
        let w_id = b32(&c["wave"]);
        let m = Meter::unlimited();
        let mut r = Reader::for_principal(who, NOW, READ, &lists, &m);
        match name {
            "isMember" => {
                assert_eq!(r.is_member(&st, &admins(0x40).admin_group, false), Ok(true));
                assert_eq!(c["result"], Json::Bool(true));
            }
            "isManager" => {
                assert_eq!(r.is_manager(&st, &w_id, &admins(0x40)), Ok(Some(Manage::AdminGroup)));
                assert_eq!(s(&c["result"]), "c", "(c), the admin group");
            }
            "isModerator" => {
                assert_eq!(r.is_moderator(&st, &w_id, &admins(0x42)), Ok(false));
                assert_eq!(c["result"], Json::Bool(false));
            }
            other => panic!("a case this test does not know: {other}"),
        }
        assert_eq!(r.reads.len(), want_n, "{name}");
        assert_eq!(reads_of(&r), want_reads(&c["reads"]), "{name}: the reads, in order");
        assert_eq!(m.op_work(), u(&c["ru"]), "{name}");
        assert_eq!(m.op_work(), want_n as u64 * READ, "{name}");
    }
}

/// A view over a handler's state that keeps every key read, in order.
struct Logged<'a> {
    inner: &'a mut dyn StateWrite,
    log: RefCell<Vec<Vec<u8>>>,
}

impl StateView for Logged<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.log.borrow_mut().push(key.to_vec());
        self.inner.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(prefix, count)
    }
}

impl StateWrite for Logged<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.inner.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.inner.delete(key)
    }
}

/// One handler run on `st` as principal `who` at `height` (time NOW), with
/// transaction ID `tx_id`: its result as [code, detail] and the keys it
/// read, in order. A success's writes stay; a failure leaves `st`.
/// What a case's handler did beyond its result and reads: the meter's
/// work (the base aside), the records it changed as the vectors list them
/// ([family, key, before, after], null for absent, by key), and 5.4's
/// newStateBytes of those writes (max(0, size after - size before), a
/// present record's size its key, its value and 64).
struct Did {
    op_work: u64,
    changes: Json,
    new_state_bytes: u64,
}

fn run<F>(st: &mut State, lists: &HeldLists, who: B32, height: u64, tx_id: B32, f: F) -> ([u64; 2], Vec<Vec<u8>>, Did)
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let params = Params::new(Rules::row7_preview([0; 32]));
    let header = TxHeader { principal: who, ..TxHeader::default() };
    let signer = Signer::Wallet { address: [0xa9; 20] };
    let block = Block { height, time_ms: NOW };
    let meter = Meter::unlimited();
    let ordinal = EntryOrdinal::new();
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &block,
        params: &params,
        tdh: lists,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &ordinal,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(&*st);
    let (res, log) = {
        let mut l = Logged { inner: &mut o, log: RefCell::new(Vec::new()) };
        let res = f(&mut l, &cx);
        (res, l.log.into_inner())
    };
    let code = match res {
        Ok(()) => [0, 0],
        Err(Fail::Rule(r)) => [u64::from(r.code), u64::from(r.detail)],
        Err(Fail::Stop(e)) => panic!("the block stopped: {e:?}"),
    };
    let before: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = st.entries().unwrap().into_iter().collect();
    if code == [0, 0] {
        let diff = o.into_diff();
        st.apply(&diff).unwrap();
    }
    let after: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = st.entries().unwrap().into_iter().collect();
    let keys: std::collections::BTreeSet<&Vec<u8>> = before.keys().chain(after.keys()).collect();
    let (mut changes, mut new_state_bytes) = (Vec::new(), 0u64);
    for k in keys {
        let (a, b) = (before.get(k), after.get(k));
        if a == b {
            continue;
        }
        let size = |x: Option<&Vec<u8>>| x.map_or(0, |x| (k.len() + x.len() + 64) as u64);
        new_state_bytes += size(b).saturating_sub(size(a));
        changes.push(serde_json::json!([named(k).0, hex(k), a.map(|x| hex(x)), b.map(|x| hex(x))]));
    }
    (code, log, Did { op_work: meter.op_work(), changes: Json::Array(changes), new_state_bytes })
}

/// The base opWork of the operation a case names (5.4's row-7 table).
fn base_op_work(op: &str) -> u64 {
    use chain_tx::ops::code;
    let c = match op {
        "GROUP_CREATE" => code::GROUP_CREATE,
        "GROUP_REPLACE" => code::GROUP_REPLACE,
        "ROLE_GRANT" => code::ROLE_GRANT,
        "ROLE_REVOKE" => code::ROLE_REVOKE,
        "WAVE_CREATE" => code::WAVE_CREATE,
        "WAVE_POLICY_REPLACE" => code::WAVE_POLICY_REPLACE,
        "WAVE_CLOSE" => code::WAVE_CLOSE,
        other => panic!("an operation this test does not price: {other}"),
    };
    chain_tx::work::base_op_work_at(c, Rules::row7_preview([0; 32]).prices()).unwrap()
}

/// Whether `want` lies in `got` in order, other keys between.
fn in_order(want: &[Vec<u8>], got: &[Vec<u8>]) -> bool {
    let mut rest = got.iter();
    want.iter().all(|w| rest.any(|g| g == w))
}

#[test]
fn operations() {
    let v = &file()["operations"];
    let (mut st, lists) = world(v);
    let cases = v["cases"].as_array().unwrap();
    let w1 = derived(0x31, kind::WAVE);
    let w2 = ids::object_id(&[0x61; 32], 0, kind::WAVE);
    let g1 = ids::object_id(&[0x51; 32], 0, kind::GROUP);
    let group_ref = |i: u8| GroupRef { group_id: derived(i, kind::GROUP), version: 0 };
    let tdh_clause =
        |min: i64| Clause { metric: wo::group::TDH, category: ZERO32, rater: ZERO32, min, max: 1_000_000_000 };
    let create =
        wo::GroupCreate { visibility: 1, predicate_mode: 2, clauses: vec![tdh_clause(10)], ..Default::default() };
    let rg = wo::RoleGrant { scope_id: w1, role: role::MODERATOR, member: p(4), expires_at: 0, expected_version: 0 };
    let replace = wo::GroupReplace {
        group_id: g1,
        expected_version: 1,
        predicate_mode: 2,
        clauses: create.clauses.clone(),
        ..Default::default()
    };
    let t = NOW + 86_400_000;
    let curator = wo::RoleGrant { scope_id: w1, role: role::CURATOR, member: p(3), expires_at: 0, expected_version: 0 };
    let wp = wo::WavePolicyReplace {
        wave_id: w1,
        expected_version: 1,
        post_group: group_ref(0x21),
        admin_group: group_ref(0x22),
        ..Default::default()
    };
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend_from_slice(&keccak256(b"wave one doc"));
    let rating = RatingSet {
        matter: 1,
        target_kind: chain_tx::ops::TARGET_WAVE,
        target: w1,
        category: ids::category_id("Art"),
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    let mut ran = 0;
    for c in cases {
        let name = s(&c["name"]);
        let who = b32(&c["principal"]);
        let (h, tx) = (HEIGHT, [0; 32]);
        let (got, log, did) = match name {
            "groupCreate" => {
                run(&mut st, &lists, who, h, [0x51; 32], |s, cx| handlers::groups::group_create(s, cx, &create))
            }
            "groupCreateUnknownCategory" => {
                let bad = wo::GroupCreate {
                    clauses: vec![Clause {
                        metric: wo::group::REP,
                        category: [0x77; 32],
                        rater: ZERO32,
                        min: 0,
                        max: 1,
                    }],
                    ..create.clone()
                };
                run(&mut st, &lists, who, h, [0x52; 32], |s, cx| handlers::groups::group_create(s, cx, &bad))
            }
            "roleGrantByController" => {
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &rg))
            }
            "roleGrantNotManager" => {
                let o = wo::RoleGrant { member: p(2), ..rg.clone() };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &o))
            }
            "roleRevokeByMember" => {
                let o = wo::RoleRevoke { scope_id: w1, role: role::MODERATOR, member: p(4), expected_version: 1 };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_revoke(s, cx, &o))
            }
            "waveCreate" => {
                let o = wo::WaveCreate { wave_type: 1, admin_group: group_ref(0x21), ..Default::default() };
                run(&mut st, &lists, who, h, [0x61; 32], |s, cx| handlers::waves::wave_create(s, cx, &o))
            }
            // 1.15: the admin group's member is refused, the controller closes it.
            "waveCloseByAdminGroupMember" | "waveCloseByController" => {
                let o = wo::WaveClose { wave_id: w2, expected_version: 1, disposition: 1 };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::waves::wave_close(s, cx, &o))
            }
            "roleGrantOnClosedWave" => {
                let o = wo::RoleGrant { scope_id: w2, ..rg.clone() };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &o))
            }
            "waveRepByController" => run(&mut st, &lists, who, h, tx, |s, cx| handlers::wave_rep::set(s, cx, &rating)),
            // draft A moved this case after wavePolicyReadGroup: the rater
            // rates wave 1 once its read group is g1, which the rater can't
            // read (before, it rated the imported wave 0x32, now public).
            "waveRepUnreadable" => run(&mut st, &lists, who, h, tx, |s, cx| handlers::wave_rep::set(s, cx, &rating)),
            // The imported group one's own sets, sorted as unit 1 writes
            // them, sent back as a GROUP_REPLACE (the vector's body CE): the
            // definition does not change, 0x100C.
            "groupReplaceImportedSameSets" => {
                let raw = chain_tx::hash::unhex(s(&c["body"])).unwrap();
                let mut r = chain_tx::schema::Reader::new(&raw);
                let body = chain_tx::schema::registry().decode_body("GroupReplaceBody", &mut r).unwrap();
                let chain_tx::schema::Value::Struct(f) = body else { panic!("a struct") };
                let o = wo::GroupReplace::from_fields(&f).unwrap();
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::group_replace(s, cx, &o))
            }
            "groupReplaceNoChange" | "groupReplaceNotController" => {
                run(&mut st, &lists, who, h + 1, tx, |s, cx| handlers::groups::group_replace(s, cx, &replace))
            }
            "groupReplace" => {
                let o = wo::GroupReplace { clauses: vec![tdh_clause(20)], ..replace.clone() };
                run(&mut st, &lists, who, h + 1, tx, |s, cx| handlers::groups::group_replace(s, cx, &o))
            }
            "groupReplaceStale" => {
                let o = wo::GroupReplace { clauses: vec![], ..replace.clone() };
                run(&mut st, &lists, who, h + 2, tx, |s, cx| handlers::groups::group_replace(s, cx, &o))
            }
            "adminGrantExpiring" => {
                let o =
                    wo::RoleGrant { scope_id: w1, role: role::ADMIN, member: p(2), expires_at: t, expected_version: 0 };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &o))
            }
            "grantOutlivesIssuer" => {
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &curator))
            }
            "grantWithinIssuer" => {
                let o = wo::RoleGrant { expires_at: t, ..curator.clone() };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &o))
            }
            "adminRevokesCuratorGrant" => {
                let o = wo::RoleRevoke { scope_id: w1, role: role::CURATOR, member: p(3), expected_version: 1 };
                run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_revoke(s, cx, &o))
            }
            "wavePolicyNoChange" => {
                run(&mut st, &lists, who, h + 3, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &wp))
            }
            "wavePolicyDocument" => {
                let o = wo::WavePolicyReplace { metadata_cid: cid.clone(), ..wp.clone() };
                run(&mut st, &lists, who, h + 3, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &o))
            }
            "wavePolicyInactiveController" => {
                let o = wo::WavePolicyReplace { expected_version: 2, new_controller: [0x7e; 32], ..wp.clone() };
                run(&mut st, &lists, who, h + 4, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &o))
            }
            "wavePolicyNewController" => {
                let o = wo::WavePolicyReplace { expected_version: 2, new_controller: p(2), ..wp.clone() };
                run(&mut st, &lists, who, h + 4, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &o))
            }
            "wavePolicyReadGroup" => {
                let o = wo::WavePolicyReplace {
                    expected_version: 2,
                    metadata_cid: cid.clone(),
                    read_group: GroupRef { group_id: g1, version: 1 },
                    ..wp.clone()
                };
                run(&mut st, &lists, who, h + 4, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &o))
            }
            "waveCloseLiveDecisions" => {
                // The generator gives wave 1 a live decision for this case
                // alone, then puts the wave back.
                let wk = keys::wave(&w1);
                let wv: Wave = typed::get(&st, &wk).unwrap();
                typed::put(&mut st, &wk, &Wave { decisions: 1, ..wv.clone() }).unwrap();
                let o = wo::WaveClose { wave_id: w1, expected_version: 3, disposition: 1 };
                let out = run(&mut st, &lists, who, h, tx, |s, cx| handlers::waves::wave_close(s, cx, &o));
                typed::put(&mut st, &wk, &wv).unwrap();
                out
            }
            // 1.15: a group that admits everyone (ALL_CLAUSES, no clause); an
            // ADMIN grant of wave 1 may not change its admin group, and its
            // controller may not name that group.
            "groupCreateEveryone" => {
                let every = wo::GroupCreate { clauses: vec![], ..create.clone() };
                run(&mut st, &lists, who, h + 5, [0x53; 32], |s, cx| handlers::groups::group_create(s, cx, &every))
            }
            "wavePolicyAdminGroupNotController" | "wavePolicyAdminGroupEveryone" => {
                let admin_group = if name == "wavePolicyAdminGroupEveryone" {
                    GroupRef { group_id: ids::object_id(&[0x53; 32], 0, kind::GROUP), version: 0 }
                } else {
                    group_ref(0x21)
                };
                let o = wo::WavePolicyReplace {
                    expected_version: 3,
                    metadata_cid: cid.clone(),
                    read_group: GroupRef { group_id: g1, version: 1 },
                    admin_group,
                    ..wp.clone()
                };
                run(&mut st, &lists, who, h + 5, tx, |s, cx| handlers::waves::wave_policy_replace(s, cx, &o))
            }
            // 1.15: an admin group of everyone gives no one manager rights.
            // The generator sets wave 1's admin group to it by a direct put;
            // p(3), who holds no role there, may not grant one. The wave is
            // put back after.
            "roleGrantEveryoneAdminGroup" => {
                let wk = keys::wave(&w1);
                let wv: Wave = typed::get(&st, &wk).unwrap();
                let everyone = GroupRef { group_id: ids::object_id(&[0x53; 32], 0, kind::GROUP), version: 0 };
                typed::put(&mut st, &wk, &Wave { admin_group: everyone, ..wv.clone() }).unwrap();
                let o = wo::RoleGrant { member: p(3), ..rg.clone() };
                let out = run(&mut st, &lists, who, h, tx, |s, cx| handlers::groups::role_grant(s, cx, &o));
                typed::put(&mut st, &wk, &wv).unwrap();
                out
            }
            other => panic!("a case this test does not know: {other}"),
        };
        let want = [u(&c["result"][0]), u(&c["result"][1])];
        assert_eq!(got, want, "{name}: the result");
        let reads: Vec<Vec<u8>> = c["reads"].as_array().unwrap().iter().map(|r| bytes(&r[1])).collect();
        let shown: Vec<(String, String)> = log.iter().map(Vec::as_slice).map(named).collect();
        assert!(in_order(&reads, &log), "{name}: the reference's reads {:?} in order among {shown:?}", c["reads"]);
        // 5.4's opWork: the base when the handler starts, its own reads
        // in it, and 3,700 for each further read it makes; the records it
        // changed and their newStateBytes (the envelope's own writes in
        // neither; the reference).
        // (The RATING_SET cases name no 1.15 operation and no opWork.)
        if let Some(op) = c.get("op") {
            assert_eq!(base_op_work(s(op)) + did.op_work, u(&c["opWork"]), "{name}: opWork");
        }
        assert_eq!(did.changes, c["changes"], "{name}: the records changed");
        assert_eq!(did.new_state_bytes, u(&c["newStateBytes"]), "{name}: newStateBytes");
        ran += 1;
    }
    assert_eq!(ran, 30, "every case");
    // Where the cases leave the state: wave 1 at version 3 under its second
    // policy, with group 1 version 1 as its read group; wave 2 CLOSED; group
    // 1 at version 2, version 1 kept; the curator grant revoked.
    let wv: Wave = typed::get(&st, &keys::wave(&w1)).unwrap();
    assert_eq!(
        (wv.version, wv.policy_version, wv.read_group, wv.metadata_cid.len()),
        (3, 2, GroupRef { group_id: g1, version: 1 }, 36)
    );
    assert_eq!(typed::get::<Wave, _>(&st, &keys::wave(&w2)).unwrap().status, wo::wave::CLOSED);
    assert_eq!(typed::get::<chain_exec::typed::Group, _>(&st, &keys::group(&g1)).unwrap().version, 2);
    let first: chain_exec::typed::GroupDef = typed::get(&st, &keys::group_def(&g1, 1)).unwrap();
    assert_eq!(first.clauses[0].min, 10);
    assert!(!records::exists(&st, &keys::role_grant(&w1, role::CURATOR, &p(3))).unwrap());
}

/// p1 rates wave 2 under state matter 3, apart from its REP budget: every
/// rating list record after, as the reference leaves them.
#[test]
fn wave_rep() {
    let v = &file()["waveRep"];
    let (mut st, lists) = world(v);
    let b = &v["body"];
    let body = RatingSet {
        matter: u(&b["matter"]) as u8,
        target_kind: u(&b["targetKind"]) as u8,
        target: b32(&b["target"]),
        category: b32(&b["category"]),
        category_name: s(&b["categoryName"]).to_string(),
        value: b["value"].as_i64().unwrap(),
        prior_version: u(&b["priorVersion"]),
    };
    assert_eq!(body.target, derived(0x32, kind::WAVE));
    let (got, ..) = run(&mut st, &lists, p(0), HEIGHT, [0; 32], |s, cx| handlers::rating::set(s, cx, &body));
    assert_eq!(got, [0, 0]);
    let families = ["Rating", "RatingByTarget", "RaterBudget", "RatingTotal", "RatingAt", "RaterAt", "RaterCount"];
    assert_eq!(family_records(&st, &families), want_records(&v["after"]));
    // The generator's own check: past p1's cap of 150, over the budget.
    let over = RatingSet { value: 200, prior_version: HEIGHT, ..body.clone() };
    let (got, ..) = run(&mut st, &lists, p(0), HEIGHT + 1, [0; 32], |s, cx| handlers::rating::set(s, cx, &over));
    assert_eq!(got, [u64::from(chain_tx::codes::OVER_RATING_BUDGET), 6 << 16]);
}

/// A scan on day 30 reaches matter 3 and cuts p1's wave rating of 120 to
/// its cap of 100: the work it used and the records after.
#[test]
fn the_rating_scan_reaches_wave_rep() {
    let v = &file()["ratingScanWaves"];
    let (mut st, _) = world(v);
    let day = u(&v["day"]) as u32;
    let caps: Vec<(B32, u128)> =
        v["caps"].as_array().unwrap().iter().map(|c| (b32(&c[0]), u128::from(u(&c[1])))).collect();
    let mut cap_of = |_: &dyn StateView, who: &B32| -> Result<u128, chain_exec::ExecError> {
        Ok(caps.iter().find(|(x, _)| x == who).map_or(0, |(_, c)| *c))
    };
    let used = chain_exec::ratings::scan::step_with(&mut st, day, 1_000_000_000, true, &mut cap_of).unwrap();
    assert_eq!(used, u(&v["ru"]), "3 raters checked, 3 wallets and one rating cut");
    assert_eq!(chain_exec::ratings::scan::step_with(&mut st, day, 1_000_000_000, true, &mut cap_of).unwrap(), 0);
    let families = ["Rating", "RaterBudget", "RatingTotal", "RatingScan"];
    assert_eq!(family_records(&st, &families), want_records(&v["after"]));
}
