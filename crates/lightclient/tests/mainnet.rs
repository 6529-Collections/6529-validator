//! The light client against real mainnet data, offline from the fixtures in
//! `tests/fixtures/` (see its README for sources and the fetch date).
//!
//! The chain: bootstrap at the first finalized checkpoint of period 1881,
//! the best update of periods 1881, 1882 and 1883, then the latest finality
//! update. Its finalized execution block must be the block 6529's JSON-RPC server
//! returned for that number.

use lightclient::config::{
    compute_sync_committee_period_at_slot, ForkSchedule, FAR_FUTURE_EPOCH, MAINNET_UNKNOWN_FORK_EPOCH,
};
use lightclient::json::{hex_bytes, parse_bootstrap, parse_finality_update, parse_updates};
use lightclient::{
    bootstrap, bootstrap_with_schedule, finalized_execution, process_finality_update, process_update, Error, Fork,
    LightClientBootstrap, LightClientFinalityUpdate, LightClientUpdate, Root, Store, MAINNET_GENESIS_VALIDATORS_ROOT,
};
use serde_json::Value;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{FIXTURES}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn manifest() -> Value {
    serde_json::from_str(&read("manifest.json")).unwrap()
}

struct Chain {
    trusted_root: Root,
    current_slot: u64,
    bootstrap: LightClientBootstrap,
    updates: Vec<LightClientUpdate>,
    finality: LightClientFinalityUpdate,
}

fn chain() -> Chain {
    let schedule = ForkSchedule::mainnet();
    let m = manifest();
    Chain {
        trusted_root: hex_bytes::<32>(m["trusted_block_root"].as_str().unwrap()).unwrap(),
        current_slot: m["wall_clock_slot_at_fetch"].as_u64().unwrap(),
        bootstrap: parse_bootstrap(&read("bootstrap.json"), &schedule).unwrap(),
        updates: parse_updates(&read("updates.json"), &schedule).unwrap(),
        finality: parse_finality_update(&read("finality_update.json"), &schedule).unwrap(),
    }
}

const GVR: &Root = &MAINNET_GENESIS_VALIDATORS_ROOT;

/// The store after the bootstrap and the first `n` updates.
fn store_after(c: &Chain, n: usize) -> Store {
    let mut store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    for u in &c.updates[..n] {
        process_update(&mut store, u, c.current_slot, GVR).unwrap();
    }
    store
}

#[test]
fn fixtures_are_the_recorded_bytes() {
    // The manifest records the SHA-256 of each raw response.
    use sha2::{Digest, Sha256};
    let m = manifest();
    for (name, hash) in m["sha256"].as_object().unwrap() {
        let bytes = std::fs::read(format!("{FIXTURES}/{name}")).unwrap();
        let got: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(hex_bytes::<32>(&format!("0x{}", hash.as_str().unwrap())).unwrap(), got, "{name}");
    }
}

#[test]
fn genesis_validators_root_matches_the_servers() {
    let m = manifest();
    assert_eq!(hex_bytes::<32>(m["genesis_validators_root"].as_str().unwrap()).unwrap(), *GVR);
}

#[test]
fn real_chain_verifies_and_yields_the_execution_block() {
    let c = chain();
    let m = manifest();
    assert_eq!(c.updates.len(), 3);

    let mut store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    assert_eq!(store.finalized_period(), 1881);
    assert!(store.next_sync_committee().is_none());

    // Period 1881: learns the committee of 1882.
    let e = process_update(&mut store, &c.updates[0], c.current_slot, GVR).unwrap();
    assert!(e.next_sync_committee_learned && !e.period_advanced);
    assert_eq!(store.finalized_period(), 1881);
    assert_eq!(store.next_sync_committee(), Some(&c.updates[0].next_sync_committee));

    // Periods 1882 and 1883: each rotates the committees and learns the next.
    for (i, period) in [(1, 1882), (2, 1883)] {
        let previous_next = store.next_sync_committee().cloned();
        let e = process_update(&mut store, &c.updates[i], c.current_slot, GVR).unwrap();
        assert!(e.finalized_advanced && e.period_advanced && e.next_sync_committee_learned, "{e:?}");
        assert_eq!(store.finalized_period(), period);
        assert_eq!(Some(store.current_sync_committee().clone()), previous_next);
        assert_eq!(store.finalized_header(), &c.updates[i].finalized_header);
    }

    // The recent finality update, signed by the 1883 committee.
    assert_eq!(compute_sync_committee_period_at_slot(c.finality.signature_slot), 1883);
    let e = process_finality_update(&mut store, &c.finality, c.current_slot, GVR).unwrap();
    assert!(e.finalized_advanced && !e.period_advanced);
    assert_eq!(store.finalized_header(), &c.finality.finalized_header);
    assert_eq!(store.schedule().fork_at_slot(store.finalized_header().beacon.slot).unwrap(), Fork::Fulu);

    let (number, hash) = finalized_execution(&store).unwrap();
    let expected = &m["expected_finalized_execution"];
    assert_eq!(number, expected["block_number"].as_u64().unwrap());
    assert_eq!(hash, hex_bytes::<32>(expected["block_hash"].as_str().unwrap()).unwrap());

    // The same finality update again is valid but changes nothing.
    let before = store.clone();
    let e = process_finality_update(&mut store, &c.finality, c.current_slot, GVR).unwrap();
    assert_eq!(e, lightclient::UpdateEffect::default());
    assert_eq!(store, before);
    // An update attesting a header older than the finalized one is not relevant.
    assert_eq!(process_update(&mut store, &c.updates[2], c.current_slot, GVR), Err(Error::NotRelevant));
    assert_eq!(store, before);
}

fn quantity(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn finalized_execution_matches_the_execution_layer() {
    // execution_block.json: eth_getBlockByNumber on 6529's JSON-RPC server for the
    // finalized block number. Every execution field the beacon chain
    // commits to must agree with the execution layer's header.
    let c = chain();
    let store = {
        let mut s = store_after(&c, 3);
        process_finality_update(&mut s, &c.finality, c.current_slot, GVR).unwrap();
        s
    };
    let block: Value = serde_json::from_str(&read("execution_block.json")).unwrap();
    assert_eq!(block["source"], "6529's JSON-RPC server");
    let r = &block["result"];
    let x = &store.finalized_header().execution;
    let h32 = |k: &str| hex_bytes::<32>(r[k].as_str().unwrap()).unwrap();

    let (number, hash) = finalized_execution(&store).unwrap();
    assert_eq!(number, quantity(&r["number"]));
    assert_eq!(hash, h32("hash"));
    assert_eq!(x.parent_hash, h32("parentHash"));
    assert_eq!(x.state_root, h32("stateRoot"));
    assert_eq!(x.receipts_root, h32("receiptsRoot"));
    assert_eq!(x.prev_randao, h32("mixHash"));
    // transactions_root and withdrawals_root are SSZ list roots on the beacon
    // side and Merkle-Patricia trie roots in the execution header: different
    // commitments to the same lists, so they are not compared.
    assert_ne!(x.withdrawals_root, h32("withdrawalsRoot"));
    assert_eq!(x.fee_recipient, hex_bytes::<20>(r["miner"].as_str().unwrap()).unwrap());
    assert_eq!(*x.logs_bloom, hex_bytes::<256>(r["logsBloom"].as_str().unwrap()).unwrap());
    assert_eq!(x.gas_limit, quantity(&r["gasLimit"]));
    assert_eq!(x.gas_used, quantity(&r["gasUsed"]));
    assert_eq!(x.timestamp, quantity(&r["timestamp"]));
    assert_eq!(x.blob_gas_used, quantity(&r["blobGasUsed"]));
    assert_eq!(x.excess_blob_gas, quantity(&r["excessBlobGas"]));
    let mut base_fee = [0u8; 32];
    base_fee[..8].copy_from_slice(&quantity(&r["baseFeePerGas"]).to_le_bytes());
    assert_eq!(x.base_fee_per_gas, base_fee);
    let extra = r["extraData"].as_str().unwrap().trim_start_matches("0x");
    let extra: Vec<u8> =
        (0..extra.len()).step_by(2).map(|i| u8::from_str_radix(&extra[i..i + 2], 16).unwrap()).collect();
    assert_eq!(x.extra_data.as_bytes(), &extra[..]);
    // EIP-4788: the execution block names its parent beacon block.
    assert_eq!(store.finalized_header().beacon.parent_root, h32("parentBeaconBlockRoot"));
}

// ---- Rejections. Each starts from a store that would accept the input. ----

fn assert_rejected(
    store: &Store,
    result: Result<lightclient::UpdateEffect, Error>,
    expected: Error,
    unchanged: &Store,
) {
    assert_eq!(result, Err(expected));
    assert_eq!(store, unchanged, "a rejected update must leave the store unchanged");
}

fn set_participants(update: &mut LightClientFinalityUpdate, n: usize) {
    let bits = &mut update.sync_aggregate.sync_committee_bits;
    *bits = [0; 64];
    for i in 0..n {
        bits[i / 8] |= 1 << (i % 8);
    }
}

#[test]
fn rejects_participation_below_two_thirds() {
    let c = chain();
    let store = store_after(&c, 3);

    let mut f = c.finality.clone();
    set_participants(&mut f, 341);
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InsufficientParticipation { participants: 341 }, &store);

    // 342 passes the threshold; the signature no longer matches the bits.
    set_participants(&mut f, 342);
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &store);

    // A real update's own bits below 2/3 too: drop signers from period 1881's update.
    let mut u = c.updates[0].clone();
    u.sync_aggregate.sync_committee_bits[..22].fill(0);
    let participants = u.sync_aggregate.num_participants();
    assert!(participants < 342);
    let fresh = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    let mut s = fresh.clone();
    let r = process_update(&mut s, &u, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InsufficientParticipation { participants }, &fresh);
}

#[test]
fn rejects_a_tampered_signature() {
    let c = chain();
    let store = store_after(&c, 3);

    // A flipped bit: not a valid G2 point, or a different one.
    let mut f = c.finality.clone();
    f.sync_aggregate.sync_committee_signature[40] ^= 0x01;
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &store);

    // A valid signature by the same committee over another header.
    let mut f = c.finality.clone();
    f.sync_aggregate = c.updates[2].sync_aggregate.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &store);

    // The right signature over a modified attested header.
    let mut f = c.finality.clone();
    f.attested_header.beacon.proposer_index += 1;
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &store);

    // A tampered signature on a committee-rotating update.
    let mut u = c.updates[1].clone();
    u.sync_aggregate.sync_committee_signature[95] ^= 0x80;
    let store1 = store_after(&c, 1);
    let mut s = store1.clone();
    let r = process_update(&mut s, &u, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &store1);
}

#[test]
fn rejects_a_tampered_finality_branch() {
    let c = chain();
    let store = store_after(&c, 3);
    for i in 0..c.finality.finality_branch.len() {
        let mut f = c.finality.clone();
        f.finality_branch[i][7] ^= 0x10;
        let mut s = store.clone();
        let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
        assert_rejected(&s, r, Error::InvalidFinalityBranch, &store);
    }
    // A different finalized header under the original branch.
    let mut f = c.finality.clone();
    f.finalized_header = c.updates[2].finalized_header.clone();
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidFinalityBranch, &store);
    // A branch of Deneb's length (6) for a Fulu header: one level short.
    let mut f = c.finality.clone();
    f.finality_branch.remove(0);
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidFinalityBranch, &store);
}

#[test]
fn rejects_a_tampered_execution_branch() {
    let c = chain();
    let store = store_after(&c, 3);
    for i in 0..4 {
        let mut f = c.finality.clone();
        f.finalized_header.execution_branch[i][0] ^= 0x01;
        let mut s = store.clone();
        let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
        assert_rejected(&s, r, Error::InvalidExecutionBranch, &store);
    }
    // The binding: another block hash or number under the same branch.
    let mut f = c.finality.clone();
    f.finalized_header.execution.block_hash[31] ^= 0x01;
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidExecutionBranch, &store);
    let mut f = c.finality.clone();
    f.finalized_header.execution.block_number += 1;
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidExecutionBranch, &store);
    // The attested header's execution branch is checked as well.
    let mut f = c.finality.clone();
    f.attested_header.execution_branch[2][5] ^= 0x01;
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidExecutionBranch, &store);
    // And the bootstrap header's.
    let mut b = c.bootstrap.clone();
    b.header.execution.receipts_root[0] ^= 0x01;
    assert_eq!(bootstrap(&c.trusted_root, &b), Err(Error::InvalidExecutionBranch));
}

#[test]
fn rejects_a_wrong_fork_version() {
    let c = chain();
    let store = store_after(&c, 3);

    // Fulu signed under Electra's version: the domain differs.
    let wrong = ForkSchedule::mainnet().with_fork_version(Fork::Fulu, [0x05, 0, 0, 0]);
    let b = bootstrap_with_schedule(wrong, &c.trusted_root, &c.bootstrap).unwrap();
    let mut s = b.clone();
    let r = process_update(&mut s, &c.updates[0], c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSignature, &b);

    // Another network's genesis validators root gives another domain too.
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &c.finality, c.current_slot, &[0x11; 32]);
    assert_rejected(&s, r, Error::InvalidSignature, &store);

    // Data that declares the wrong fork for its slot.
    let schedule = ForkSchedule::mainnet();
    let relabelled = read("finality_update.json").replacen("\"version\":\"fulu\"", "\"version\":\"electra\"", 1);
    assert_ne!(relabelled, read("finality_update.json"));
    assert_eq!(
        parse_finality_update(&relabelled, &schedule),
        Err(Error::ForkMismatch { declared: "electra", expected: "fulu" })
    );
    // A fork this build does not know.
    let gloas = read("finality_update.json").replacen("\"version\":\"fulu\"", "\"version\":\"gloas\"", 1);
    assert_eq!(parse_finality_update(&gloas, &schedule), Err(Error::UnknownForkName("gloas".into())));
}

#[test]
fn rejects_slots_past_the_unknown_fork_horizon() {
    let c = chain();
    // Suppose the next fork were scheduled at the finality update's epoch and
    // this build did not know it: everything from there fails closed.
    let attested_epoch = c.finality.attested_header.beacon.slot / 32;
    let horizon = ForkSchedule::mainnet().with_unknown_fork_epoch(attested_epoch);
    let mut store = bootstrap_with_schedule(horizon, &c.trusted_root, &c.bootstrap).unwrap();
    for u in &c.updates {
        process_update(&mut store, u, c.current_slot, GVR).unwrap();
    }
    let before = store.clone();
    let r = process_finality_update(&mut store, &c.finality, c.current_slot, GVR);
    assert_rejected(&store, r, Error::UnknownFork { epoch: attested_epoch }, &before);
    assert!(matches!(parse_finality_update(&read("finality_update.json"), &horizon), Err(Error::UnknownFork { .. })));
    // The mainnet horizon is closed although Gloas is unscheduled: it is the
    // first epoch of the earliest reported Glamsterdam date, after every
    // slot in these fixtures and the clock that fetched them.
    let mainnet = ForkSchedule::mainnet();
    assert_eq!(mainnet.unknown_fork_epoch(), MAINNET_UNKNOWN_FORK_EPOCH);
    assert_ne!(mainnet.unknown_fork_epoch(), FAR_FUTURE_EPOCH);
    assert!(c.current_slot / 32 < MAINNET_UNKNOWN_FORK_EPOCH);
}

#[test]
fn refuses_a_store_older_than_the_weak_subjectivity_period() {
    // P27 section 3.2 rule 5: after an absence longer than the
    // weak-subjectivity period, nothing continues the store.
    let c = chain();
    let ws = ForkSchedule::mainnet().weak_subjectivity_period();
    let fresh = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    let finalized_epoch = c.bootstrap.header.beacon.slot / 32;
    // The last slot of the last epoch within the period: accepted.
    let last_in_time = (finalized_epoch + ws + 1) * 32 - 1;
    let mut s = fresh.clone();
    assert!(process_update(&mut s, &c.updates[0], last_in_time, GVR).unwrap().next_sync_committee_learned);
    // One slot later: refused, whatever the update, and the store unchanged.
    let too_late = last_in_time + 1;
    let expired = Error::WeakSubjectivityExpired { finalized_epoch, current_epoch: finalized_epoch + ws + 1 };
    assert_eq!(fresh.check_weak_subjectivity(last_in_time), Ok(()));
    assert_eq!(fresh.check_weak_subjectivity(too_late), Err(expired.clone()));
    let mut s = fresh.clone();
    let r = process_update(&mut s, &c.updates[0], too_late, GVR);
    assert_rejected(&s, r, expired.clone(), &fresh);
    // A new bootstrap from the same old root does not help: it needs a
    // trusted root inside the period.
    let again = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    assert_eq!(again.check_weak_subjectivity(too_late), Err(expired));

    // The age counts from the latest finalized header: the store that
    // followed every period is checked against its own.
    let store = store_after(&c, 3);
    let epoch = store.finalized_header().beacon.slot / 32;
    let late = (epoch + ws + 1) * 32;
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &c.finality, late, GVR);
    assert_rejected(
        &s,
        r,
        Error::WeakSubjectivityExpired { finalized_epoch: epoch, current_epoch: epoch + ws + 1 },
        &store,
    );
    assert!(process_finality_update(&mut s, &c.finality, late - 1, GVR).unwrap().finalized_advanced);

    // The period is configurable.
    let longer = ForkSchedule::mainnet().with_weak_subjectivity_period(ws + 1);
    let mut s = bootstrap_with_schedule(longer, &c.trusted_root, &c.bootstrap).unwrap();
    assert!(process_update(&mut s, &c.updates[0], too_late, GVR).is_ok());
    let shorter = ForkSchedule::mainnet().with_weak_subjectivity_period(10);
    let mut s = bootstrap_with_schedule(shorter, &c.trusted_root, &c.bootstrap).unwrap();
    assert!(matches!(
        process_update(&mut s, &c.updates[0], c.current_slot, GVR),
        Err(Error::WeakSubjectivityExpired { .. })
    ));
}

#[test]
fn rejects_duplicate_json_keys() {
    // A last-one-wins parser would read the second slot; this one refuses.
    let schedule = ForkSchedule::mainnet();
    let original = read("finality_update.json");
    let twice = original.replacen("\"slot\":\"15432641\"", "\"slot\":\"15432641\",\"slot\":\"15432640\"", 1);
    assert_ne!(twice, original);
    let r = parse_finality_update(&twice, &schedule);
    assert!(matches!(&r, Err(Error::Decode(m)) if m.contains("duplicate key \"slot\"")), "{r:?}");
    // The same value twice is refused as well, and so is an escaped twin.
    let same = original.replacen(
        "\"signature_slot\":\"15432642\"",
        "\"signature_slot\":\"15432642\",\"signature_slot\":\"15432642\"",
        1,
    );
    assert!(matches!(parse_finality_update(&same, &schedule), Err(Error::Decode(_))));
    let escaped = original.replacen("\"version\":\"fulu\"", "\"version\":\"fulu\",\"versio\\u006e\":\"fulu\"", 1);
    assert_ne!(escaped, original);
    assert!(matches!(parse_finality_update(&escaped, &schedule), Err(Error::Decode(_))));
    // In an updates array and a bootstrap too.
    let updates =
        read("updates.json").replacen("\"signature_slot\":", "\"signature_slot\":\"1\",\"signature_slot\":", 1);
    assert!(matches!(parse_updates(&updates, &schedule), Err(Error::Decode(_))));
    let b = read("bootstrap.json").replacen("\"proposer_index\":", "\"proposer_index\":\"1\",\"proposer_index\":", 1);
    assert!(matches!(parse_bootstrap(&b, &schedule), Err(Error::Decode(_))));
    // The original still decodes.
    assert!(parse_finality_update(&original, &schedule).is_ok());
}

#[test]
fn rejects_an_update_from_a_period_not_following_the_store() {
    let c = chain();
    let fresh = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();

    // Next committee unknown: only the store's own period is accepted.
    for (i, period) in [(1, 1882), (2, 1883)] {
        let mut s = fresh.clone();
        let r = process_update(&mut s, &c.updates[i], c.current_slot, GVR);
        assert_rejected(&s, r, Error::PeriodNotFollowing { store_period: 1881, update_period: period }, &fresh);
    }
    let mut s = fresh.clone();
    let r = process_finality_update(&mut s, &c.finality, c.current_slot, GVR);
    assert_rejected(&s, r, Error::PeriodNotFollowing { store_period: 1881, update_period: 1883 }, &fresh);

    // Next committee known (period 1881 processed): 1883 skips 1882.
    let store1 = store_after(&c, 1);
    let mut s = store1.clone();
    let r = process_update(&mut s, &c.updates[2], c.current_slot, GVR);
    assert_rejected(&s, r, Error::PeriodNotFollowing { store_period: 1881, update_period: 1883 }, &store1);
    let r = process_finality_update(&mut s, &c.finality, c.current_slot, GVR);
    assert_rejected(&s, r, Error::PeriodNotFollowing { store_period: 1881, update_period: 1883 }, &store1);

    // An older period's update after the store moved on.
    let store3 = store_after(&c, 3);
    let mut s = store3.clone();
    let r = process_update(&mut s, &c.updates[0], c.current_slot, GVR);
    assert_rejected(&s, r, Error::PeriodNotFollowing { store_period: 1883, update_period: 1881 }, &store3);
}

#[test]
fn rejects_bad_bootstraps() {
    let c = chain();
    // Another root.
    let mut root = c.trusted_root;
    root[0] ^= 1;
    assert_eq!(bootstrap(&root, &c.bootstrap), Err(Error::TrustedRootMismatch));
    // A committee member swapped.
    let mut b = c.bootstrap.clone();
    b.current_sync_committee.pubkeys.swap(0, 1);
    assert_eq!(bootstrap(&c.trusted_root, &b), Err(Error::InvalidCurrentSyncCommitteeBranch));
    // A tampered branch node.
    let mut b = c.bootstrap.clone();
    b.current_sync_committee_branch[3][9] ^= 4;
    assert_eq!(bootstrap(&c.trusted_root, &b), Err(Error::InvalidCurrentSyncCommitteeBranch));
    // Deneb's branch length on an Electra-or-later header.
    let mut b = c.bootstrap.clone();
    b.current_sync_committee_branch.remove(0);
    assert_eq!(bootstrap(&c.trusted_root, &b), Err(Error::InvalidCurrentSyncCommitteeBranch));
    // A zero-padded (normalized) branch still verifies.
    let mut b = c.bootstrap.clone();
    b.current_sync_committee_branch.insert(0, [0; 32]);
    assert!(bootstrap(&c.trusted_root, &b).is_ok());
}

#[test]
fn rejects_tampered_next_sync_committee() {
    let c = chain();
    let fresh = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    let mut u = c.updates[0].clone();
    u.next_sync_committee.aggregate_pubkey[5] ^= 1;
    let mut s = fresh.clone();
    let r = process_update(&mut s, &u, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidNextSyncCommitteeBranch, &fresh);
    let mut u = c.updates[0].clone();
    u.next_sync_committee_branch[4][0] ^= 1;
    let r = process_update(&mut s, &u, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidNextSyncCommitteeBranch, &fresh);

    // Once known, a different committee for the same period is refused.
    let store1 = store_after(&c, 1);
    let mut u = c.updates[0].clone();
    u.next_sync_committee = c.updates[1].next_sync_committee.clone();
    u.attested_header = c.updates[0].attested_header.clone();
    let mut s = store1.clone();
    let r = process_update(&mut s, &u, c.current_slot, GVR);
    assert_rejected(&s, r, Error::NextSyncCommitteeMismatch, &store1);
}

#[test]
fn rejects_bad_slot_order() {
    let c = chain();
    let store = store_after(&c, 3);
    let mut s = store.clone();
    // The current slot before the signature slot: an update from the future.
    let r = process_finality_update(&mut s, &c.finality, c.finality.signature_slot - 1, GVR);
    assert_rejected(&s, r, Error::InvalidSlotOrder, &store);
    // Signature slot not after the attested slot.
    let mut f = c.finality.clone();
    f.signature_slot = f.attested_header.beacon.slot;
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidSlotOrder, &store);
    // The current slot equal to the signature slot is fine.
    let mut s = store.clone();
    assert!(process_finality_update(&mut s, &c.finality, c.finality.signature_slot, GVR).is_ok());
}

#[test]
fn rejects_unproven_finality_claims() {
    let c = chain();
    let store = store_after(&c, 3);
    // A finalized header without a finality branch.
    let mut f = c.finality.clone();
    f.finality_branch = vec![[0; 32]; 7];
    let mut s = store.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::UnexpectedFinalizedHeader, &store);
    // The attested header passed off as finalized (what a forced update does).
    let mut f = c.finality.clone();
    f.finalized_header = f.attested_header.clone();
    let r = process_finality_update(&mut s, &f, c.current_slot, GVR);
    assert_rejected(&s, r, Error::InvalidFinalityBranch, &store);
}

#[test]
fn finalized_execution_from_a_bootstrap() {
    // The bootstrap header is post-Capella and its execution branch was
    // checked, so it already names an execution block.
    let c = chain();
    let store = bootstrap(&c.trusted_root, &c.bootstrap).unwrap();
    let (number, hash) = finalized_execution(&store).unwrap();
    assert_eq!(number, c.bootstrap.header.execution.block_number);
    assert_eq!(hash, c.bootstrap.header.execution.block_hash);
}
