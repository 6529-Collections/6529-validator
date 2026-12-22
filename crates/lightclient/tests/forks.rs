//! Real mainnet chains across each fork that changed the light-client
//! containers, offline from `tests/fixtures/forks/` (see the fixtures
//! README): Bellatrix to Capella (periods 757-758), Capella to Deneb
//! (1052-1053) and Deneb to Electra (1421-1422). Each chain bootstraps in
//! the first period, processes both periods' updates, and must finalize the
//! execution block that 6529's JSON-RPC server returned.

use lightclient::config::{ForkEntry, ForkSchedule, FAR_FUTURE_EPOCH};
use lightclient::json::{hex_bytes, parse_bootstrap, parse_updates};
use lightclient::{
    bootstrap, bootstrap_with_schedule, finalized_execution, process_update, Error, Fork, LightClientBootstrap,
    LightClientUpdate, Root, Store, MAINNET_GENESIS_VALIDATORS_ROOT,
};
use serde_json::Value;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/forks");
const GVR: &Root = &MAINNET_GENESIS_VALIDATORS_ROOT;

fn read(path: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURES}/{path}")).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn manifest() -> Value {
    serde_json::from_str(&read("manifest.json")).unwrap()
}

struct Chain {
    trusted_root: Root,
    /// The clock of a client that followed the chain when it was live: the
    /// last update's signature slot. Today's clock is years past the
    /// weak-subjectivity period of these stores.
    current_slot: u64,
    /// The wall clock when the fixtures were fetched.
    fetch_slot: u64,
    bootstrap: LightClientBootstrap,
    updates: Vec<LightClientUpdate>,
    expected: (u64, Root),
    rpc_block: Value,
}

fn chain(name: &str) -> Chain {
    let m = manifest();
    let c = &m["chains"][name];
    let schedule = ForkSchedule::mainnet();
    let rpc: Value = serde_json::from_str(&read(&format!("{name}/execution_block.json"))).unwrap();
    let updates = parse_updates(&read(&format!("{name}/updates.json")), &schedule).unwrap();
    Chain {
        trusted_root: hex_bytes::<32>(c["trusted_block_root"].as_str().unwrap()).unwrap(),
        current_slot: updates.iter().map(|u| u.signature_slot).max().unwrap(),
        fetch_slot: m["wall_clock_slot_at_fetch"].as_u64().unwrap(),
        bootstrap: parse_bootstrap(&read(&format!("{name}/bootstrap.json")), &schedule).unwrap(),
        updates,
        expected: (
            c["expected_finalized_execution"]["block_number"].as_u64().unwrap(),
            hex_bytes::<32>(c["expected_finalized_execution"]["block_hash"].as_str().unwrap()).unwrap(),
        ),
        rpc_block: rpc["result"].clone(),
    }
}

/// Bootstraps and processes both updates; checks the result against the
/// manifest and 6529's JSON-RPC server.
fn run(name: &str, forks: [Fork; 2]) -> Store {
    let c = chain(name);
    let schedule = ForkSchedule::mainnet();
    for (u, fork) in c.updates.iter().zip(forks) {
        assert_eq!(schedule.fork_at_slot(u.attested_header.beacon.slot).unwrap(), fork);
    }
    let mut store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    let first_period = store.finalized_period();
    let e = process_update(&mut store, &c.updates[0], c.current_slot, GVR).unwrap();
    assert!(e.next_sync_committee_learned, "{name}: {e:?}");
    let e = process_update(&mut store, &c.updates[1], c.current_slot, GVR).unwrap();
    assert!(e.finalized_advanced && e.period_advanced, "{name}: {e:?}");
    assert_eq!(store.finalized_period(), first_period + 1);

    let (number, hash) = finalized_execution(&store).unwrap();
    assert_eq!((number, hash), c.expected, "{name}");
    let r = &c.rpc_block;
    assert_eq!(number, u64::from_str_radix(r["number"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap());
    assert_eq!(hash, hex_bytes::<32>(r["hash"].as_str().unwrap()).unwrap());
    let x = &store.finalized_header().execution;
    assert_eq!(x.state_root, hex_bytes::<32>(r["stateRoot"].as_str().unwrap()).unwrap());
    assert_eq!(x.receipts_root, hex_bytes::<32>(r["receiptsRoot"].as_str().unwrap()).unwrap());
    assert_eq!(x.parent_hash, hex_bytes::<32>(r["parentHash"].as_str().unwrap()).unwrap());
    store
}

#[test]
fn fixtures_are_the_recorded_bytes() {
    use sha2::{Digest, Sha256};
    let m = manifest();
    for (name, c) in m["chains"].as_object().unwrap() {
        for (file, hash) in c["sha256"].as_object().unwrap() {
            let bytes = std::fs::read(format!("{FIXTURES}/{name}/{file}")).unwrap();
            let got: [u8; 32] = Sha256::digest(&bytes).into();
            assert_eq!(hex_bytes::<32>(&format!("0x{}", hash.as_str().unwrap())).unwrap(), got, "{name}/{file}");
        }
    }
}

#[test]
fn bellatrix_to_capella() {
    let c = chain("capella");
    // A Bellatrix header has no execution payload: nothing to bind yet.
    assert_eq!(ForkSchedule::mainnet().fork_at_slot(c.bootstrap.header.beacon.slot).unwrap(), Fork::Bellatrix);
    assert_eq!(c.bootstrap.header.execution, lightclient::ExecutionPayloadHeader::empty());
    let store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    assert_eq!(finalized_execution(&store), Err(Error::NoExecutionPayload));

    // After the Capella update the finalized header binds an execution block
    // through the 15-field Capella payload header root.
    let store = run("capella", [Fork::Bellatrix, Fork::Capella]);
    let fin = store.finalized_header();
    assert_eq!(store.schedule().fork_at_slot(fin.beacon.slot).unwrap(), Fork::Capella);
    assert_eq!(fin.execution.blob_gas_used, 0);

    // Blob gas fields are not allowed before Deneb.
    let mut u = c.updates[1].clone();
    u.finalized_header.execution.excess_blob_gas = 1;
    let mut s = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    process_update(&mut s, &c.updates[0], c.current_slot, GVR).unwrap();
    assert_eq!(process_update(&mut s, &u, c.current_slot, GVR), Err(Error::UnexpectedBlobGas));
    // Execution data on a pre-Capella header is refused.
    let mut b = c.bootstrap.clone();
    b.header.execution.block_number = 1;
    assert_eq!(bootstrap(&c.trusted_root, &b), Err(Error::UnexpectedExecutionPayload));
}

#[test]
fn capella_to_deneb() {
    let store = run("deneb", [Fork::Capella, Fork::Deneb]);
    assert_eq!(store.schedule().fork_at_slot(store.finalized_header().beacon.slot).unwrap(), Fork::Deneb);

    // With Deneb scheduled later, the Deneb headers are read as Capella ones:
    // their blob gas fields are refused, and without them the execution root
    // is computed in the Capella shape and the execution branch fails.
    let c = chain("deneb");
    let x = &c.updates[1].attested_header.execution;
    assert!(x.blob_gas_used != 0 || x.excess_blob_gas != 0);
    let mut forks = *ForkSchedule::mainnet().forks();
    forks[Fork::Deneb as usize] =
        ForkEntry { fork: Fork::Deneb, version: [4, 0, 0, 0], epoch: forks[Fork::Electra as usize].epoch };
    let late_deneb = ForkSchedule::new(forks, FAR_FUTURE_EPOCH).unwrap();
    let mut s = bootstrap_with_schedule(late_deneb, &c.trusted_root, &c.bootstrap).unwrap();
    process_update(&mut s, &c.updates[0], c.current_slot, GVR).unwrap();
    let before = s.clone();
    assert_eq!(process_update(&mut s, &c.updates[1], c.current_slot, GVR), Err(Error::UnexpectedBlobGas));
    let mut u = c.updates[1].clone();
    for h in [&mut u.attested_header, &mut u.finalized_header] {
        h.execution.blob_gas_used = 0;
        h.execution.excess_blob_gas = 0;
    }
    assert_eq!(process_update(&mut s, &u, c.current_slot, GVR), Err(Error::InvalidExecutionBranch));
    assert_eq!(s, before);
}

#[test]
fn deneb_to_electra() {
    let c = chain("electra");
    // Deneb's branches: 5 and 6 nodes. Electra's: 6 and 7.
    assert_eq!(c.bootstrap.current_sync_committee_branch.len(), 5);
    assert_eq!((c.updates[0].next_sync_committee_branch.len(), c.updates[0].finality_branch.len()), (5, 6));
    assert_eq!((c.updates[1].next_sync_committee_branch.len(), c.updates[1].finality_branch.len()), (6, 7));
    let store = run("electra", [Fork::Deneb, Fork::Electra]);
    assert_eq!(store.schedule().fork_at_slot(store.finalized_header().beacon.slot).unwrap(), Fork::Electra);

    // Without Electra's generalized indices (Electra unscheduled), the
    // Electra update's finality branch does not prove.
    let mut forks = *ForkSchedule::mainnet().forks();
    forks[Fork::Electra as usize].epoch = FAR_FUTURE_EPOCH;
    forks[Fork::Fulu as usize].epoch = FAR_FUTURE_EPOCH;
    let no_electra = ForkSchedule::new(forks, FAR_FUTURE_EPOCH).unwrap();
    let mut s = bootstrap_with_schedule(no_electra, &c.trusted_root, &c.bootstrap).unwrap();
    process_update(&mut s, &c.updates[0], c.current_slot, GVR).unwrap();
    let before = s.clone();
    assert_eq!(process_update(&mut s, &c.updates[1], c.current_slot, GVR), Err(Error::InvalidFinalityBranch));
    assert_eq!(s, before);

    // The Electra update signed under Deneb's fork version fails too.
    let deneb_version = ForkSchedule::mainnet().with_fork_version(Fork::Electra, [4, 0, 0, 0]);
    let mut s = bootstrap_with_schedule(deneb_version, &c.trusted_root, &c.bootstrap).unwrap();
    process_update(&mut s, &c.updates[0], c.current_slot, GVR).unwrap();
    assert_eq!(process_update(&mut s, &c.updates[1], c.current_slot, GVR), Err(Error::InvalidSignature));
}

#[test]
fn historical_chains_are_refused_at_todays_clock() {
    // P27 section 3.2 rule 5: years later, these stores are far beyond the
    // weak-subjectivity period, so the clock that fetched them refuses to
    // continue them; only a new bootstrap from a recent root would.
    for name in ["capella", "deneb", "electra"] {
        let c = chain(name);
        let store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
        let expired = Error::WeakSubjectivityExpired {
            finalized_epoch: c.bootstrap.header.beacon.slot / 32,
            current_epoch: c.fetch_slot / 32,
        };
        assert_eq!(store.check_weak_subjectivity(c.fetch_slot), Err(expired.clone()), "{name}");
        let mut s = store.clone();
        assert_eq!(process_update(&mut s, &c.updates[0], c.fetch_slot, GVR), Err(expired), "{name}");
        assert_eq!(s, store);
        // At the chain's own time the same update is accepted.
        assert!(process_update(&mut s, &c.updates[0], c.current_slot, GVR).is_ok(), "{name}");
    }
}
