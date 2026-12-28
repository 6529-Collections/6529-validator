//! Execute the signed prefix of CHAIN-SPEC 5.9 through its finalized
//! height. Give the reader the resulting witnesses and the genesis list.

use super::*;
use chain_block::anchor::GenesisFiles;
use chain_block::copy::match_bytes;
use chain_block::frame::{apply_block, Inputs, Parent, Verdict};
use chain_block::testing::Held;
use chain_node::bls::KeysBls;
use chain_node::genesis::{self, Genesis};
use chain_node::read::evidence::{Snapshot, SnapshotError};
use chain_node::store::AnchorRecord;
use chain_state::{keys, StateProof};
use chain_tx::block::HEADER_VERSION;
use chain_tx::hash::{hex, unhex, unhex32};
use node_api::chain::{EvidenceAt, EvidenceError, EvidenceState};
use serde_json::Value;

fn sample() -> (Genesis, Snapshot, EvidenceAt, Point, Point) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/chain-spec-vectors.json");
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let log = &doc["5"]["v1Log"];
    let a = &log["anchor"];
    let bytes = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
    let id = unhex32(a["stateCommitmentFields"]["networkId"].as_str().unwrap()).unwrap();
    let files = GenesisFiles {
        reservations: None,
        roster: &bytes(&a["genesisFiles"]["roster"]),
        schedule: &bytes(&a["genesisFiles"]["schedule"]),
    };
    let bls = KeysBls::new();
    let g = genesis::from_files(&id, &chain_tx::consensus::registry_domain(), &files, &bls).unwrap();
    let finalized = &log["blocks"][72]["finality"]["finalized"];
    let mut state = g.anchor.state.fork();
    let mut beside = g.anchor.beside.clone();
    let (mut root, mut slot) = (g.anchor.root, 0);
    let mut lists = Held::default();
    lists.keep(std::slice::from_ref(&g.anchor.roster));
    let mut results = Vec::new();
    let mut words = [[0; 32]; 18];
    for height in 1..=40 {
        let block = bytes(&log["blocks"][height - 1]["block"]);
        let m = match_bytes(&block, &id, &g.schedule, &bls).unwrap();
        let parent = Parent::new(&state, root, slot, (height - 1) as u64, &beside);
        let inputs = Inputs {
            sched: &g.schedule,
            tdh: &chain_exec::tdh::HeldLists::new(),
            rosters: &lists,
            bls: &bls,
            secp: &chain_tx::sig::Native,
            start: &g.anchor.start,
        };
        slot = m.block().header.slot;
        let Verdict::Valid(applied) = apply_block(&parent, &m, slot, &inputs).unwrap() else {
            panic!("signed block {height} must execute");
        };
        root = m.root();
        state.commit(applied.prepared).unwrap();
        lists.keep(&applied.fixes);
        words = applied.commitment.words();
        results = applied.results;
        beside = applied.beside;
    }
    assert_eq!(hex(&root), finalized["root"].as_str().unwrap());
    let block = bytes(&log["blocks"][39]["block"]);
    let m = match_bytes(&block, &id, &g.schedule, &bls).unwrap();
    let h = &m.block().header;
    let fields = chain_state::StateCommitment::from_words(&words).unwrap();
    let day = g.anchor.roster.day;
    let keys = [keys::principal(&[99; 32]), keys::finality(), keys::roster(day)];
    let proofs = keys
        .iter()
        .map(|key| {
            StateProof {
                header_version: HEADER_VERSION,
                header_fields_hash: h.fields_hash(),
                fields: fields.clone(),
                proof: state.prove(key).unwrap(),
            }
            .encode()
        })
        .collect();
    let at = EvidenceAt::parse(
        "40",
        &hex(&m.root()),
        Some(&day.to_string()),
        [hex(&keys[0]).as_str(), hex(&keys[1]).as_str()],
    )
    .unwrap();
    let point = Point { height: h.height, slot, root, time_ms: fields.native_time };
    let last = &log["blocks"][72];
    let tip = Point {
        height: 73,
        slot: last["slot"].as_u64().unwrap(),
        root: unhex32(last["blockRoot"].as_str().unwrap()).unwrap(),
        time_ms: last["stateCommitmentFields"]["nativeTime"].as_u64().unwrap(),
    };
    let snapshot = Snapshot {
        anchor: AnchorRecord {
            root: g.anchor.root,
            chain_activation_id: *g.activation_id(),
            genesis_files_root: g.anchor.genesis_files_root,
        },
        block,
        words,
        proofs,
        results,
        roster: g.anchor.roster.entries.clone(),
        history: beside.history.encode(),
    };
    (g, snapshot, at, point, tip)
}

#[test]
fn the_selected_state_has_exact_bytes_and_proofs_and_one_read_limit() {
    use EvidenceError::{Disabled, Pruned, Unavailable};
    let (g, s, at, point, tip) = sample();
    let make = |drift: bool, result: Result<Snapshot, SnapshotError>| {
        let mut read = read_of(vec![], vec![], tip, None);
        read.schedule = Arc::new(g.schedule.clone());
        read.finalized = point;
        let snapshot = Arc::new(RwLock::new(read));
        let head = snapshot.clone();
        let id = *g.network_id();
        let domain = *g.anchor.start.domain.domain();
        let status = move || ChainInfo { network_id: Some(id), registry_domain: domain, ..info(ChainState::Live) };
        EngineChainApi::new(Arc::new(move || Some(Arc::new(head.read().unwrap().clone()))), Arc::new(status))
            .with_snapshot(Arc::new(move |_, req, reply| {
                assert_eq!((req.height, req.root), (40, point.root));
                assert_eq!(req.keys.last(), Some(&keys::roster(req.day.unwrap())));
                if drift {
                    snapshot.write().unwrap().head.root[0] ^= 1;
                }
                reply(result.clone());
                true
            }))
    };
    let gate: crate::FinalizedFn = Arc::new(|_| panic!("shared limit"));
    let api = make(false, Ok(s.clone()));
    assert_eq!(api.evidence_state(&at), Err(Disabled));
    let live = api.with_finalized_record(gate.clone());
    let wire = live.evidence_state(&at).unwrap();
    assert_eq!(live.clone().finalized_record(), Err(ChainApiError::Unavailable));
    assert_eq!(wire.block, hex(&s.block));
    assert!(!wire.proofs[0].member && wire.proofs[1].member && wire.proofs[2].member);
    assert_eq!(wire.roster.as_ref().unwrap().entries.len(), s.roster.len());
    let check = |wire: &EvidenceState| crate::evidence::check_state(&at, wire, &g);
    let (matched, results) = check(&wire).unwrap();
    assert_eq!(matched.root(), point.root);
    assert_eq!(results, s.results);
    let api = |drift, outcome| make(drift, outcome).with_finalized_record(gate.clone()).evidence_state(&at);
    assert_eq!(api(true, Ok(s.clone())), Err(Unavailable));
    assert_eq!(api(true, Err(SnapshotError::Pruned)), Err(Unavailable));
    assert_eq!(api(false, Err(SnapshotError::Pruned)), Err(Pruned));
    assert_eq!(api(false, Err(SnapshotError::Unavailable)), Err(Unavailable));
    for i in 0..16 {
        let mut bad = wire.clone();
        let list = bad.roster.as_mut().unwrap();
        match i {
            0 => bad.proofs[0].member = true,
            1 => bad.proofs.swap(0, 1),
            2 => bad.proofs[0].state_proof.push_str("00"),
            3 => bad.words[2] = hex(&[0; 32]),
            4 => bad.history.push_str("00"),
            5 => bad.block.push_str("00"),
            6 => bad.schedule_prefix.push_str("00"),
            7 => bad.finalized_root = hex(&[7; 32]),
            8 => bad.activation_id = hex(&[8; 32]),
            9 => bad.genesis_files_root = hex(&[9; 32]),
            10 => list.entries[0].pubkey = hex(&[10; 48]),
            11 => list.entries[0].account = hex(&[11; 32]),
            12 => list.entries[0].first ^= true,
            13 => list.entries[0].weight.0 += 1,
            14 => list.entries.reverse(),
            _ => list.flags ^= 1,
        }
        assert!(check(&bad).is_none(), "mutation {i}");
    }
    for i in 0..5 {
        let mut bad = s.clone();
        match i {
            0 => {
                bad.roster.pop();
            }
            1 => bad.proofs.swap(0, 1),
            2 => bad.results.push(Default::default()),
            3 => bad.words[2][31] ^= 1,
            _ => bad.history[7] ^= 1,
        }
        assert_eq!(api(false, Ok(bad)), Err(Unavailable), "worker mutation {i}");
    }
}
