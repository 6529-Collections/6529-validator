use super::*;

const NID: B32 = [0x6d; 32];
const FIRST_DAY: u32 = 20_800;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("h15-devnet-chain-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_slot_lasts_two_real_seconds_or_more_and_epochs_divide_the_day() {
    // (cycle seconds, slot): the module doc's clock.
    for (cs, slot) in
        [(720, 240_000), (600, 300_000), (86_400, 2_000), (256, 675_000), (120, 1_800_000), (60, 2_700_000)]
    {
        let s = slot_ms(cs);
        assert_eq!(s, slot, "cycle {cs}");
        assert_eq!(s % 1_000, 0);
        assert_eq!(DAY_MS % (u64::from(s) * u64::from(SLOTS_PER_EPOCH)), 0, "cycle {cs}: an epoch divides the day");
        let real = u64::from(s) * u64::from(cs) / 86_400;
        // At least 2 s whenever 4 epochs a day still give it: from 64 s
        // cycles up.
        assert!(real >= MIN_REAL_SLOT_MS || cs < 64, "cycle {cs}: {real} ms");
        assert!(DAY_MS / (u64::from(s) * u64::from(SLOTS_PER_EPOCH)) >= MIN_EPOCHS_A_DAY);
    }
    // Each is the shortest that keeps 2 s: the next divisor up is shorter.
    assert!(u64::from(slot_ms(720)) * 720 / 86_400 < 2_100);
}

#[test]
fn a_devnets_rules_pass_3_2s_checks_with_its_slot_times_in_proportion() {
    let r = rules(NID, 720, FIRST_DAY + 1).unwrap();
    assert!(r.faults().is_empty());
    // The launch's 8 slots an epoch, so the epoch and committee math is the network's.
    assert_eq!((r.slot_ms, r.slots_per_epoch), (240_000, Rules::v1(NID).slots_per_epoch));
    // blockSendMs: 500 real ms, above its 4,000 ms share (33 real ms).
    assert_eq!(r.block_send_ms, 60_000);
    assert_eq!(r.vote_deadline_ms, 136_000);
    assert!(r.vote_deadline_ms < r.slot_ms && r.block_send_ms < r.vote_deadline_ms);
    assert_eq!(r.issuance_start_day, FIRST_DAY + 1);
    assert_eq!(r.system_chunk_items, r.most_system_chunk_items());
    // The launch's roster fix, 22:00, as an epoch after it still ends in the day.
    assert_eq!(r.roster_fix_ms, Rules::v1(NID).roster_fix_ms);
    assert_eq!(r.network_id, NID);
    // Every cycle length from MIN_CYCLE_SECONDS passes, its system budget
    // raised as far as it needs; below it nothing does, and the refusal
    // says why.
    let launch = Rules::v1(NID).system_work_bps;
    let mut seen = Vec::new();
    for cs in [480, 600, 720, 900, 3_600, 86_400] {
        let r = rules(NID, cs, FIRST_DAY + 1).unwrap_or_else(|f| panic!("cycle {cs}: {f:?}"));
        assert!(r.faults().is_empty());
        // The proposer has 500 real ms or more, and the voters some after.
        let real = |ms: u32| u64::from(ms) * u64::from(cs) / 86_400;
        assert!(u64::from(r.block_send_ms) * u64::from(cs) >= MIN_REAL_SEND_MS * 86_400, "cycle {cs}");
        assert!(real(r.vote_deadline_ms) >= real(r.block_send_ms) + 500, "cycle {cs}");
        // The least budget that passes: 100 less is refused for it.
        if r.system_work_bps > launch {
            let mut less = r.clone();
            less.system_work_bps -= 100;
            less.system_chunk_items = less.most_system_chunk_items();
            assert!(less.faults().iter().any(|f| f.contains("systemWorkBps holds")), "cycle {cs}");
        }
        seen.push((cs, r.system_work_bps));
    }
    // Shorter days take more of a slot: the budget never falls as the
    // cycle shortens, and the full day keeps the launch's.
    assert!(seen.windows(2).all(|w| w[0].1 >= w[1].1), "{seen:?}");
    assert_eq!(seen.last().map(|s| s.1), Some(launch), "{seen:?}");
    const { assert!(MIN_CYCLE_SECONDS == 480) };
    for cs in [60, 120, 240, 432] {
        let f = rules(NID, cs, FIRST_DAY + 1).unwrap_err();
        assert!(f.iter().all(|x| x.contains("systemWorkBps holds")), "cycle {cs}: {f:?}");
    }
}

#[test]
fn the_wallet_list_holds_each_test_wallet_once_ascending_with_tdh_1() {
    let w = |b: u8| [b; 20];
    let l = wallet_list(FIRST_DAY, &[w(3), w(1), w(2), w(1)]);
    assert_eq!(l.day, FIRST_DAY);
    assert_eq!(l.leaves.iter().map(|x| x.wallet).collect::<Vec<_>>(), vec![w(1), w(2), w(3)]);
    for x in &l.leaves {
        assert_eq!((x.identity_tdh, x.wallet_tdh, x.wallet_count), (1, 1, 1));
        assert_eq!(x.cid, keccak256(&x.wallet));
    }
}

#[test]
fn the_schedule_is_entry_0_at_the_day_after_the_first() {
    let r = rules(NID, 720, FIRST_DAY + 1).unwrap();
    let (file, t0) = schedule(&r, FIRST_DAY).unwrap();
    assert_eq!(t0, u64::from(FIRST_DAY + 1) * DAY_MS);
    // The anchor reads it as a release's: one entry, these values, at T0.
    let sched = chain_block::anchor::schedule_of(&NID, &file).unwrap();
    assert_eq!(sched.entries().len(), 1);
    assert_eq!(sched.entries()[0].activation_time_ms, t0);
    assert_eq!(sched.rules_at(0).unwrap().slot_ms, 240_000);
}

#[test]
fn the_main_chains_launch_rules_keep_their_bytes() {
    // The send floor is a devnet's alone. The 6529 chain's launch rules
    // are Rules::v1 of its NETWORK_ID, and the release's genesis tool
    // (tools/chain-schedule, which doesn't use this crate) writes entry 0
    // of them. For the rc.16 cut's genesis day, 20,769, that schedule file
    // is the one the cut's genesis report names: 1,063 bytes, this
    // keccak256. A change to these rules changes it.
    let mut main = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    assert_eq!((main.slot_ms, main.block_send_ms, main.vote_deadline_ms), (30_000, 500, 17_000));
    main.issuance_start_day = 20_769;
    let file = genesis::entry0(&main, 20_769 * DAY_MS).unwrap();
    assert_eq!(file.len(), 1_063);
    assert_eq!(hex(&keccak256(&file)), "0x7e16bcb4f6631a1ee070f55a52a3a9d36d3b124b0b049d79b2cc59fd91617567");
}

fn made() -> Made {
    let r = rules(NID, 720, FIRST_DAY + 1).unwrap();
    let (schedule, t0_ms) = schedule(&r, FIRST_DAY).unwrap();
    Made {
        chain_id: chain_id("local", 1),
        network_id: NID,
        rules: r,
        t0_ms,
        schedule,
        release_schedule: None,
        roster: vec![0x41, 0x16, 0, 2, 9, 9],
        anchor_root: [1; 32],
        chain_activation_id: [2; 32],
        genesis_files_root: [3; 32],
        wallet_root: [4; 32],
        identities: None,
        waves: None,
    }
}

#[test]
fn the_files_go_to_the_devnet_and_each_nodes_genesis_folder() {
    let m = made();
    let d = dir("files");
    let nodes: Vec<PathBuf> = (0..3).map(|i| d.join(format!("node-{i}"))).collect();
    write(&d, &m, 720, &nodes).unwrap();
    let own = devnet_chain_dir(&d);
    let id_line = format!("{}\n", hex(&NID));
    assert_eq!(std::fs::read(own.join("roster")).unwrap(), m.roster);
    assert_eq!(std::fs::read(own.join("schedule")).unwrap(), m.schedule);
    assert_eq!(std::fs::read_to_string(own.join("network-id")).unwrap(), id_line);
    for n in &nodes {
        let g = node_genesis_dir(n);
        assert_eq!(g, n.join("chain").join("genesis"));
        assert_eq!(std::fs::read(g.join("roster")).unwrap(), m.roster);
        assert_eq!(std::fs::read(g.join("schedule")).unwrap(), m.schedule);
        assert_eq!(std::fs::read_to_string(g.join("network-id")).unwrap(), id_line);
    }
    let s: Value = serde_json::from_str(&std::fs::read_to_string(own.join("genesis.json")).unwrap()).unwrap();
    assert_eq!(s["chainId"], "6529-chain-devnet-local-1");
    assert_eq!(s["networkId"], hex(&NID));
    assert_eq!((s["slotMs"].as_u64(), s["slotsPerEpoch"].as_u64()), (Some(240_000), Some(8)));
    assert_eq!((s["voteDeadlineMs"].as_u64(), s["blockSendMs"].as_u64()), (Some(136_000), Some(60_000)));
    assert_eq!(s["t0Ms"].as_u64(), Some(m.t0_ms));
    assert_eq!(s["realSlotMs"].as_u64(), Some(2_000));
    assert_eq!(s["anchorRoot"], hex(&[1; 32]));
    // Writing again replaces the files.
    let mut m2 = m.clone();
    m2.roster = vec![7; 8];
    write(&d, &m2, 720, &nodes).unwrap();
    assert_eq!(std::fs::read(node_genesis_dir(&nodes[1]).join("roster")).unwrap(), vec![7; 8]);
}

/// `--rule-day 3=+D` takes the core's rule version 3 entry as a release's
/// cut does: at the devnet's launch values for rule version 3
/// ([`rule_v3::launch`]) the core takes it, and the release schedule
/// carries it; at the clock's own values the core refuses it for 3.2's
/// budget rules, with its words.
#[test]
fn rule_version_3_on_a_devnet_is_the_cores_entry() {
    use chain_tx::schedule::{decode_schedule_file, node_schedule, rule_entry, Schedule};
    let r = rule_v3::launch(&rules(NID, 720, FIRST_DAY + 1).unwrap()).unwrap();
    let (sched, t0_ms) = schedule(&r, FIRST_DAY).unwrap();
    let got = release_schedule(&sched, NID, &[(2, 1), (3, 2)], 720);
    let e0 = decode_schedule_file(&sched).unwrap()[0].clone();
    let rv2 = rule_entry(&Schedule::new(vec![e0.clone()], NID), 2, Some(day_of(t0_ms) + 1)).unwrap();
    let rv3 = rule_entry(&Schedule::new(vec![e0.clone(), rv2.clone()], NID), 3, Some(day_of(t0_ms) + 2)).unwrap();
    assert!(node_schedule(&[e0.clone(), rv2.clone(), rv3.clone()], &[], &e0, NID).is_ok());
    let file = got.unwrap().expect("a release schedule");
    assert_eq!(decode_schedule_file(&file).unwrap(), [e0, rv2, rv3], "the core's entries");
    // The clock's own values: a budget rule refuses rule version 3.
    let e = release_schedule(&made().schedule, NID, &[(2, 1), (3, 2)], 720).unwrap_err();
    assert!(e.contains("systemWorkBps holds") || e.contains("a block's system commit at most 2%"), "{e}");
}

/// Rule version 4 on a devnet (P61 8.2): the core's entry with its
/// backupDelayMs scaled to the devnet's clock, 400 real ms or more before
/// its vote deadline and a whole 100 real ms, above its blockSendMs and
/// below its boost window's end, so the release schedule passes 3.2, where
/// the core's 15,000 would not on a fast clock: 84,000 protocol ms, 0.7 s
/// real, at 720 s cycles; 15,000 at mainnet's clock.
#[test]
fn rule_version_4_on_a_devnet_backs_up_before_its_vote_deadline() {
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let r = rule_v3::launch(&rules(NID, 720, FIRST_DAY + 1).unwrap()).unwrap();
    let (sched, _) = schedule(&r, FIRST_DAY).unwrap();
    let file = release_schedule(&sched, NID, &[(2, 1), (3, 2), (4, 3)], 720).unwrap().expect("a release schedule");
    let entries = decode_schedule_file(&file).unwrap();
    assert_eq!(entries.len(), 4);
    let s = Schedule::new(entries.clone(), NID);
    assert_eq!(s.check(), Vec::<String>::new());
    let r4 = s.rules(3).unwrap();
    assert_eq!(r4.version, 4);
    assert_eq!(r4.backup_delay(), 84_000, "0.7 s real at 720 s cycles");
    let real = |ms: u32| u64::from(ms) * 720 / 86_400;
    assert!(real(r4.vote_deadline_ms) - real(r4.backup_delay()) >= 400);
    // Mainnet's clock: mainnet's 15,000.
    let main = Rules { version: 3, ..Rules::v1(NID) };
    let e = chain_tx::schedule::Entry::new(4, vec![(0x0105, 15_000u32.to_be_bytes().to_vec())], 0, 0);
    assert_eq!(backup_entry(&e, &main, 86_400).params, [(0x0105, 15_000u32.to_be_bytes().to_vec())]);
    assert!(r4.block_send_ms < r4.backup_delay() && u64::from(r4.backup_delay()) < r4.boost_window_ms());
    assert_eq!(entries[3].params.len(), 1, "backupDelayMs alone");
}

/// [`rule_v3::launch`]: from each cycle that takes rule version 3, the
/// clock's values with only `systemWorkBps` raised, the least that passes,
/// and `systemChunkItems` the most each rule version allows. Entry 0 passes
/// 3.2, and the core takes rule versions 2 and 3 after it. Below
/// [`rule_v3::MIN_CYCLE_SECONDS_V3`] the shortest slot gives 240 slots a
/// day, too few at any budget, and the refusal says so.
#[test]
fn rule_version_3_s_launch_values_pass_3_2() {
    use rule_v3::{faults_under_v3, launch, with_rule_v3, MIN_CYCLE_SECONDS_V3, MIN_SLOTS_A_DAY_V3};
    for cs in [MIN_CYCLE_SECONDS_V3, 600, 720, 900, 3_600, 86_400] {
        let clock = rules(NID, cs, FIRST_DAY + 1).unwrap();
        assert!(!faults_under_v3(&clock).unwrap().is_empty(), "cycle {cs}: the clock's values fail under 3");
        let fit = launch(&clock).unwrap_or_else(|e| panic!("cycle {cs}: {e}"));
        assert_eq!(
            fit,
            Rules { system_work_bps: fit.system_work_bps, system_chunk_items: fit.system_chunk_items, ..clock.clone() },
            "cycle {cs}: nothing else moves"
        );
        assert!(fit.faults().is_empty(), "cycle {cs}: {:?}", fit.faults());
        assert_eq!(faults_under_v3(&fit).unwrap(), Vec::<String>::new(), "cycle {cs}");
        let sched = with_rule_v3(&fit).unwrap();
        let most: Vec<u32> = (0..3).map(|i| sched.rules(i).unwrap().most_system_chunk_items()).collect();
        assert_eq!(fit.system_chunk_items, *most.iter().min().unwrap(), "cycle {cs}: {most:?}");
        assert_eq!(sched.rules(2).unwrap().version, 3);
        assert!(fit.system_work_bps >= clock.system_work_bps && fit.system_chunk_items < clock.system_chunk_items);
        // The least budget: 100 less fails rule version 3's worst day.
        if fit.system_work_bps > clock.system_work_bps {
            let less = Rules { system_work_bps: fit.system_work_bps - 100, ..fit.clone() };
            let f = faults_under_v3(&less).unwrap();
            assert!(f.iter().any(|x| x.contains("systemWorkBps holds")), "cycle {cs}: {f:?}");
        }
    }
    // At the default 720 s cycles: 6,300 bps and 14,428 items become 6,900
    // and 14,381.
    let clock = rules(NID, 720, FIRST_DAY + 1).unwrap();
    let fit = launch(&clock).unwrap();
    assert_eq!((clock.system_work_bps, clock.system_chunk_items), (6_300, 14_428));
    assert_eq!((fit.system_work_bps, fit.system_chunk_items), (6_900, 14_381));
    // 576 s is the shortest cycle: its slot gives 288 slots a day, the one
    // below it 240.
    let slots = |cs: u32| DAY_MS / u64::from(slot_ms(cs));
    assert_eq!((slots(MIN_CYCLE_SECONDS_V3), slots(MIN_CYCLE_SECONDS_V3 - 1)), (MIN_SLOTS_A_DAY_V3, 240));
    for cs in [MIN_CYCLE_SECONDS, 540, MIN_CYCLE_SECONDS_V3 - 1] {
        let e = launch(&rules(NID, cs, FIRST_DAY + 1).unwrap()).unwrap_err();
        assert!(e.contains("a chain day of 240 slots") && e.contains("cycles of 576 seconds"), "cycle {cs}: {e}");
    }
}

/// [`rule_v3::refit`] moves nothing without a rule version 3 day, so a
/// devnet made without one, or with rule version 2 alone, keeps its values
/// and its genesis files byte for byte. With one, entry 0 carries
/// [`rule_v3::launch`]'s values at the same T0.
#[test]
fn only_a_rule_version_3_day_moves_a_devnets_launch_values() {
    use chain_tx::schedule::decode_schedule_file;
    let clock = rules(NID, 720, FIRST_DAY + 1).unwrap();
    let (file, t0_ms) = schedule(&clock, FIRST_DAY).unwrap();
    for days in [vec![], vec![(2, 1)], vec![(2, 1), (3, 2)]] {
        let (r, f) = rule_v3::refit(clock.clone(), file.clone(), FIRST_DAY, &days).unwrap();
        if rule_v3::has_rule_v3(&days) {
            assert_eq!(r, rule_v3::launch(&clock).unwrap());
            let e0 = &decode_schedule_file(&f).unwrap()[0];
            assert_eq!((e0.activation_time_ms, e0.activation_slot), (t0_ms, 0), "the same T0");
            assert_eq!(f, schedule(&r, FIRST_DAY).unwrap().0);
        } else {
            assert_eq!((&r, &f), (&clock, &file), "{days:?}: as they were");
        }
    }
    // Through files(): the same with rule version 2 alone; with rule
    // version 3, the launch values.
    let bls = chain_node::bls::KeysBls::new();
    let mut inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1)]);
    let plain = files(&inp, &bls).unwrap();
    inp.rule_days = vec![(2, 1)];
    let rv2 = files(&inp, &bls).unwrap();
    assert_eq!((&rv2.rules, &rv2.schedule, &rv2.roster), (&plain.rules, &plain.schedule, &plain.roster));
    inp.rule_days = vec![(2, 1), (3, 2)];
    assert_eq!(files(&inp, &bls).unwrap().rules, rule_v3::launch(&plain.rules).unwrap());
}

fn day_of(ms: u64) -> u32 {
    u32::try_from(ms / DAY_MS).unwrap()
}

/// Rule version 5 (TDH agreement) on a devnet: `--rule-day 2=+1 3=+2 4=+3
/// 5=+4`, the activation devnet's days, over rule version 3's launch values
/// (as `devnet init` refits them), gives a release schedule a node takes:
/// rule version 5 on day T0 + 4 with the core's entry (tdhAgreeMode 1,
/// tdhApplyFromMs 0), at the default 720 s cycles and at 600.
#[test]
fn rule_version_5_goes_into_a_devnets_release_schedule() {
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    for cycle in [720, 600] {
        let r = rule_v3::launch(&rules(NID, cycle, FIRST_DAY + 1).unwrap()).unwrap();
        let (sched, t0_ms) = schedule(&r, FIRST_DAY).unwrap();
        let days = [(2, 1), (3, 2), (4, 3), (5, 4)];
        let file = release_schedule(&sched, NID, &days, cycle).unwrap().expect("a release schedule");
        let e = decode_schedule_file(&file).unwrap();
        assert_eq!(e.iter().map(|x| x.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
        assert_eq!(e[4].activation_time_ms, t0_ms + 4 * DAY_MS, "rule version 5 from day T0 + 4");
        let s = Schedule::new(e, NID);
        let r = s.rules(4).expect("rule version 5's rule set");
        assert_eq!(r.version, chain_tx::rules::TDH_AGREE_RULE_VERSION);
        assert_eq!(r.tdh_agree_mode(), 1);
        assert_eq!(r.tdh_apply_from_ms, 0);
    }
}

/// `--rule-day 2=+1`: rule version 2 from the start of the day after T0's,
/// the core's entry over the devnet's entry 0, in `release-schedule` beside
/// the genesis files of the devnet and of each node, and in genesis.json.
/// A relaunch without one leaves no file behind; a version out of order is
/// refused before anything is written.
#[test]
fn a_rule_day_goes_into_each_nodes_release_schedule() {
    use chain_tx::schedule::decode_schedule_file;
    let m = made();
    assert_eq!(release_schedule(&m.schedule, NID, &[], 720).unwrap(), None);
    let file = release_schedule(&m.schedule, NID, &[(2, 1)], 720).unwrap().expect("a release schedule");
    let e = decode_schedule_file(&file).unwrap();
    assert_eq!(e[0], decode_schedule_file(&m.schedule).unwrap()[0], "entry 0, the genesis's");
    assert_eq!((e.len(), e[1].rule_version, e[1].activation_time_ms), (2, 2, m.t0_ms + DAY_MS));
    let e = release_schedule(&m.schedule, NID, &[(3, 1)], 720).unwrap_err();
    assert!(e.contains("rule version 3 on day T0 + 1"), "{e}");
    let d = dir("rule-day");
    let nodes: Vec<PathBuf> = (0..2).map(|i| d.join(format!("node-{i}"))).collect();
    let with = Made { release_schedule: Some(file.clone()), ..m.clone() };
    write(&d, &with, 720, &nodes).unwrap();
    let file_name = chain_node::genesis::RELEASE_SCHEDULE;
    assert_eq!(std::fs::read(devnet_chain_dir(&d).join(file_name)).unwrap(), file);
    for n in &nodes {
        assert_eq!(std::fs::read(node_genesis_dir(n).join(file_name)).unwrap(), file);
    }
    let s: Value =
        serde_json::from_str(&std::fs::read_to_string(devnet_chain_dir(&d).join("genesis.json")).unwrap()).unwrap();
    assert_eq!(s["ruleDays"][0]["ruleVersion"].as_u64(), Some(2));
    assert_eq!(s["ruleDays"][0]["day"].as_u64(), Some(m.t0_ms / DAY_MS + 1));
    write(&d, &m, 720, &nodes).unwrap();
    assert!(!node_genesis_dir(&nodes[0]).join(file_name).exists(), "a relaunch without a rule day leaves none");
    let _ = std::fs::remove_dir_all(&d);
}

/// `--import-file`: the file goes beside the genesis files of the devnet
/// and of each node as `identities`, and a relaunch without one leaves
/// none behind; a release schedule with no entry that registers
/// `importFileHash` (rule versions 2 to 5 register none) is refused, as is
/// none at all.
#[test]
fn an_import_file_needs_the_rule_version_that_registers_its_hash() {
    let m = made();
    let file = release_schedule(&m.schedule, NID, &[(2, 1)], 720).unwrap().expect("a release schedule");
    for later in [None, Some(file.as_slice())] {
        let e = with_import_file(later, b"an identities file", NID).unwrap_err();
        assert!(e.contains("registers importFileHash"), "{e}");
    }
    let d = dir("import-file");
    let nodes: Vec<PathBuf> = (0..2).map(|i| d.join(format!("node-{i}"))).collect();
    let bytes = b"the bytes a node's start check reads".to_vec();
    let with = Made { identities: Some(bytes.clone()), ..m.clone() };
    write(&d, &with, 720, &nodes).unwrap();
    let name = chain_node::genesis::IDENTITIES;
    assert_eq!(std::fs::read(devnet_chain_dir(&d).join(name)).unwrap(), bytes);
    for n in &nodes {
        assert_eq!(std::fs::read(node_genesis_dir(n).join(name)).unwrap(), bytes);
    }
    let s: Value =
        serde_json::from_str(&std::fs::read_to_string(devnet_chain_dir(&d).join("genesis.json")).unwrap()).unwrap();
    assert_eq!(s["importFileHash"].as_str(), Some(hex(&chain_tx::hash::keccak256(&bytes)).as_str()));
    write(&d, &m, 720, &nodes).unwrap();
    assert!(!node_genesis_dir(&nodes[0]).join(name).exists(), "a relaunch without the file leaves none");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_devnets_chain_id_differs_from_its_daily_one_and_from_its_relaunch() {
    let daily = node_api::NetworkParams::devnet("local").unwrap();
    let (one, two) = (chain_id("local", 1), chain_id("local", 2));
    assert_eq!(one, "6529-chain-devnet-local-1");
    assert_ne!(network_id(&one), daily.network_id);
    assert_ne!(network_id(&one), network_id(&two));
    assert_ne!(network_id(&one), network_id(&chain_id("other", 1)));
    // Derived as chain-schedule derives a devnet's.
    let c = keccak256(format!("{one} no genesis").as_bytes());
    assert_eq!(network_id(&one), chain_tx::ids::network_id(&one, &c));
}

fn domain() -> B32 {
    keccak256(b"devnet chain test registry")
}

/// A daily grant by the test wallet of `seed`, naming test key `key` with
/// its daily proof, signed by the wallet: as `devnet init` signs each test
/// identity's.
fn grant(seed: &str, key: u32, auth_version: u64) -> protocol::messages::Grant {
    use chain_tx::testing::Wallet;
    let account = keys::Address(Wallet::from_seed(seed.as_bytes()).address());
    let sk = keys::bls::SecretKey::from_ikm(&keccak256(format!("devnet chain test key {key}").as_bytes())).unwrap();
    let k = protocol::messages::GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(&domain(), &account) };
    let mut g = protocol::messages::Grant {
        account,
        auth_version,
        ref_block_number: 7,
        ref_block_hash: [5; 32],
        keys: if key == 0 { vec![] } else { vec![k] },
        wallet_signature: [0; 65],
    };
    g.wallet_signature = keys::eip712::sign(&keccak256(seed.as_bytes()), &g.grant_hash(&domain())).unwrap();
    g
}

fn inputs(grants: &[protocol::messages::Grant]) -> Inputs {
    let mut book = crate::books::Grants::default();
    for g in grants {
        book.insert(protocol::grants::validate_grant(g, &domain(), true).unwrap());
    }
    Inputs {
        name: "local".into(),
        launch: 1,
        cycle_seconds: 720,
        real_slot_ms: None,
        first_day: FIRST_DAY,
        grants_book: crate::store::seal(&book.encode()),
        wallets: grants.iter().map(|g| g.account.0).collect(),
        cutoff_block: 7,
        registry_domain: domain(),
        rule_days: Vec::new(),
        import_file: None,
        waves_file: None,
        eth_input: None,
    }
}

#[test]
fn the_first_roster_comes_from_the_devnets_own_daily_grants() {
    // The owner's direction: each test identity's daily grant seats it,
    // weighed by the devnet's wallet list, under the chain's own ID.
    let bls = chain_node::bls::KeysBls::new();
    let inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1), grant("c", 3, 1)]);
    let f = files(&inp, &bls).unwrap();
    assert_eq!(f.chain_id, "6529-chain-devnet-local-1");
    assert_eq!(f.network_id, network_id(&f.chain_id));
    assert_eq!(f.t0_ms, u64::from(FIRST_DAY + 1) * DAY_MS);
    let roster = chain_block::genesis::decode_v2(&f.roster).unwrap();
    assert_eq!(
        roster,
        chain_block::genesis::decode_v2(&files(&inp, &bls).unwrap().roster).unwrap(),
        "one input, one file"
    );
    assert_eq!(roster.accounts.len(), 3);
    // A relaunch: the same grants under a new NETWORK_ID.
    let again = files(&Inputs { launch: 2, ..inp.clone() }, &bls).unwrap();
    assert_ne!(again.network_id, f.network_id);
    assert_eq!(again.wallet_root, f.wallet_root);
}

#[test]
fn a_grant_the_roster_leaves_out_or_a_slow_clock_is_refused() {
    let bls = chain_node::bls::KeysBls::new();
    // A revocation names no key: the roster leaves its wallet out, and the
    // devnet's own identities must all be seated.
    let e = files(&inputs(&[grant("a", 1, 1), grant("r", 0, 1)]), &bls).unwrap_err();
    assert!(e.contains("leaves out") && e.contains("Revoked"), "{e}");
    let mut slow = inputs(&[grant("a", 1, 1)]);
    slow.cycle_seconds = MIN_CYCLE_SECONDS - 1;
    let e = files(&slow, &bls).unwrap_err();
    assert!(e.contains("480 seconds or more"), "{e}");
}

#[test]
fn a_relaunch_reads_back_what_init_kept() {
    let d = dir("inputs");
    let mut inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1)]);
    save_inputs(&d, &inp).unwrap();
    assert_eq!(load_inputs(&d).unwrap(), inp);
    inp.rule_days = vec![(2, 1), (3, 4)];
    save_inputs(&d, &inp).unwrap();
    assert_eq!(load_inputs(&d).unwrap().rule_days, inp.rule_days, "the rule days a relaunch keeps");
    // An init before rc.18 wrote none: entry 0 alone.
    let path = devnet_chain_dir(&d).join("inputs.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("ruleDays");
    std::fs::write(&path, v.to_string()).unwrap();
    assert!(load_inputs(&d).unwrap().rule_days.is_empty());
    // A set slot is kept, and a relaunch's files have it. (Without the
    // rule days: rule version 3's daily work doesn't fit 240 slots of
    // 360 s, and files() says so.)
    let set = Inputs { cycle_seconds: 7_200, real_slot_ms: Some(30_000), rule_days: Vec::new(), ..inp.clone() };
    save_inputs(&d, &set).unwrap();
    let back = load_inputs(&d).unwrap();
    assert_eq!(back, set);
    let bls = chain_node::bls::KeysBls::new();
    let again = files(&Inputs { launch: 2, ..back }, &bls).unwrap();
    assert_eq!(again.rules.slot_ms, 360_000, "30 real seconds at 7,200 s cycles");
    // inputs.json from before the set slot: none.
    let path = devnet_chain_dir(&d).join("inputs.json");
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("realSlotMs");
    std::fs::write(&path, v.to_string()).unwrap();
    assert_eq!(load_inputs(&d).unwrap().real_slot_ms, None);
    v["realSlotMs"] = json!("30 s");
    std::fs::write(&path, v.to_string()).unwrap();
    assert!(load_inputs(&d).unwrap_err().contains("realSlotMs"));
    std::fs::write(devnet_chain_dir(&d).join("inputs.json"), "{}").unwrap();
    assert!(load_inputs(&d).unwrap_err().contains("inputs.json"));
}

/// A set slot (`devnet init --chain-slot-seconds`): mainnet's 30 s at
/// 2-hour cycles and 15 s at 1-hour ones pass 3.2's checks, with mainnet's
/// own real times; a cycle that can't take the slot is refused, naming the
/// shortest that can.
#[test]
fn a_set_slot_runs_at_mainnets_clock_on_a_cycle_that_takes_it() {
    for (cs, real, deadline) in [(7_200, 30_000, 17_000), (3_600, 15_000, 8_500)] {
        let r = clock_rules(NID, cs, Some(real), FIRST_DAY + 1).unwrap_or_else(|e| panic!("{cs}: {e}"));
        assert!(r.faults().is_empty());
        let real_of = |ms: u32| u64::from(ms) * u64::from(cs) / 86_400;
        assert_eq!(real_of(r.slot_ms), real, "cycle {cs}");
        assert_eq!(r.slot_ms, 360_000, "240 slots a day");
        assert_eq!(real_of(r.block_send_ms), 500, "blockSendMs as mainnet's 500 ms");
        assert_eq!(real_of(r.vote_deadline_ms), deadline, "voteDeadlineMs 17/30 of the slot");
        assert_eq!(r.slots_per_epoch, SLOTS_PER_EPOCH);
        assert_eq!(cycle_for(NID, real, FIRST_DAY + 1), Some(cs), "the shortest cycle that takes it");
    }
    // Unset: the shortest slot, as before.
    assert_eq!(clock_rules(NID, 720, None, FIRST_DAY + 1).unwrap(), rules(NID, 720, FIRST_DAY + 1).unwrap());
    // Refused, each naming the cycle that works.
    let refused = |cs: u32, real: u64| clock_rules(NID, cs, Some(real), FIRST_DAY + 1).unwrap_err();
    assert_eq!(
        refused(3_600, 30_000),
        "a 30 s slot: at 3600 s cycles a chain day holds 120 slots, too few for the chain's daily system work. \
         Cycles of 7200 s take it."
    );
    let e = refused(1_800, 30_000);
    assert!(e.contains("comes to 1440 protocol seconds, which doesn't divide the day") && e.contains("7200 s"), "{e}");
    let e = refused(720, 30_000);
    assert!(e.contains("a chain day holds 3 epochs, and the chain needs at least 4") && e.contains("7200 s"), "{e}");
    let e = refused(7_000, 30_000);
    assert!(e.contains("7000 s cycles don't divide the day's 86,400 seconds"), "{e}");
    assert!(refused(7_200, 2_500).contains("must be whole seconds"));
    assert!(refused(7_200, 1_000).contains("2 or more"));
    assert!(refused(7_200, 1_800_000).contains("No cycle of a day or less takes it."));
    // The same as data, for devnet init's own words.
    let r = set_slot_rules(NID, 3_600, 30_000, FIRST_DAY + 1).unwrap_err();
    assert!(matches!(&r, SlotRefused::Cycle { works: Some(7_200), .. }), "{r:?}");
    assert_eq!(set_slot_rules(NID, 7_200, 1_000, FIRST_DAY + 1).unwrap_err(), SlotRefused::Short);
    assert_eq!(
        set_slot_rules(NID, 7_200, 1_800_000, FIRST_DAY + 1).unwrap_err(),
        SlotRefused::Cycle {
            why: "at 7200 s cycles it comes to 21600 protocol seconds, which doesn't divide the day into 8-slot epochs"
                .into(),
            works: None
        }
    );
    // files() takes it from the inputs.
    let bls = chain_node::bls::KeysBls::new();
    let mut inp = inputs(&[grant("a", 1, 1)]);
    inp.real_slot_ms = Some(30_000);
    let e = files(&inp, &bls).unwrap_err();
    assert!(e.starts_with("a 30 s slot: at 720 s cycles"), "{e}");
    inp.cycle_seconds = 7_200;
    assert_eq!(files(&inp, &bls).unwrap().rules.slot_ms, 360_000);
}

#[test]
fn the_grants_roster_builds_the_anchor_with_every_account_seated() {
    // The lane's assert on grant_roster: the devnet's first roster file
    // builds the anchor a node builds, and seats each test identity's
    // account, its ValidatorAuth at its grant's authVersion as it is (8.1,
    // the reference; 1 for these grants).
    use chain_exec::typed::{self, ValidatorAuth};
    let bls = chain_node::bls::KeysBls::new();
    let inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1), grant("c", 3, 1)]);
    let m = genesis(&inp, &bls).unwrap();
    let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &m.roster, schedule: &m.schedule };
    let g = chain_node::genesis::from_files(&m.network_id, &inp.registry_domain, &files, &bls).unwrap();
    assert_eq!(g.anchor.root, m.anchor_root);
    assert_eq!(*g.activation_id(), m.chain_activation_id);
    for w in &inp.wallets {
        let key = chain_state::keys::validator_auth(&chain_tx::hash::address_word(w));
        let va = typed::get::<ValidatorAuth, _>(&g.anchor.state, &key).unwrap();
        assert_eq!(va.auth_version, 1, "{}: its grant's authVersion", hex(w));
    }
}

/// The registryDomain isn't committed in the files: a node given another
/// than the one the devnet's grants are signed under, another devnet's or
/// the main family's, refuses the anchor at 8.1's check 4 (0x0201, the
/// wallet's signature, field 9), so its chain stays off. Under its own the
/// same files anchor.
#[test]
fn a_node_given_another_registry_domain_refuses_the_anchor() {
    use chain_block::anchor::AnchorFault;
    use chain_exec::consensus::auth::AnchorRefused;
    let bls = chain_node::bls::KeysBls::new();
    let inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1)]);
    let m = genesis(&inp, &bls).unwrap();
    let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &m.roster, schedule: &m.schedule };
    let own = chain_node::genesis::from_files(&m.network_id, &inp.registry_domain, &files, &bls).unwrap();
    assert_eq!(own.anchor.root, m.anchor_root);
    let devnet = node_api::NetworkParams::devnet("another").unwrap().registry_domain;
    for (what, other) in [("another devnet's", devnet), ("the main family's", chain_tx::consensus::registry_domain())] {
        assert_ne!(other, inp.registry_domain, "{what}");
        match chain_node::genesis::from_files(&m.network_id, &other, &files, &bls) {
            Err(chain_node::genesis::GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::Account {
                reject,
                ..
            }))) => assert_eq!(reject, chain_tx::codes::Reject::field(0x0201, 9, 0), "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }
}

#[test]
fn an_anchor_refusing_a_grant_is_said_in_words() {
    // The wallet whose grant the anchor refused, the check, and P61's
    // code, not a debug dump.
    use chain_block::anchor::AnchorFault;
    use chain_exec::consensus::auth::AnchorRefused;
    let bls = chain_node::bls::KeysBls::new();
    let inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1)]);
    let f = files(&inp, &bls).unwrap();
    let first = chain_block::genesis::decode_v2(&f.roster).unwrap().accounts[0].auth.wallet;
    let refused = |field: u32| {
        chain_node::genesis::GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::Account {
            index: 0,
            reject: chain_tx::codes::Reject::field(0x0201, field, 0),
        }))
    };
    let words = anchor_words(&refused(9), &f.roster);
    assert!(words.contains(&hex(&first)), "{words}");
    assert!(words.contains("its wallet's signature over its daily grant"), "{words}");
    assert!(words.contains("0x0201"), "{words}");
    assert!(!words.contains("Refused("), "{words}");
    assert!(anchor_words(&refused(7), &f.roster).contains("possession proof"));
}

/// Rule version 6 on a devnet (P61 1.14): the core's entry, with
/// `systemChunkItems` lowered to what 3.2's commit rule allows once the
/// identity import's records count (`commit_fit`), so the release schedule
/// passes 3.2 on the fast clock; and `--import-file` sets its
/// `importFileHash` to the file's keccak256, which the node's start check
/// accepts.
#[test]
fn rule_version_6_fits_a_devnets_clock_and_takes_the_import_file() {
    use chain_tx::identities::{IdentitiesFile, IdentityEntry};
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let r = rule_v3::launch(&rules(NID, 720, FIRST_DAY + 1).unwrap()).unwrap();
    let (sched, _) = schedule(&r, FIRST_DAY).unwrap();
    let days = [(2, 1), (3, 2), (4, 3), (5, 4), (6, 5)];
    let file = release_schedule(&sched, NID, &days, 720).unwrap().expect("a release schedule");
    let entries = decode_schedule_file(&file).unwrap();
    assert_eq!(entries.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
    let s = Schedule::new(entries.clone(), NID);
    assert_eq!(s.check(), Vec::<String>::new());
    let (r5, r6) = (s.rules(4).unwrap(), s.rules(5).unwrap());
    assert!(r6.commit_rule_holds() && r6.system_chunk_items <= r5.system_chunk_items);
    let w = [7u8; 20];
    let ids = vec![IdentityEntry {
        legacy_id: [1; 16],
        wallets: vec![w],
        primary: w,
        handle: "devnet".into(),
        ..IdentityEntry::default()
    }];
    let bytes = IdentitiesFile { identities: ids, ..IdentitiesFile::default() }.with_counts().encode();
    let with = with_import_file(Some(&file), &bytes, NID).unwrap();
    let e = decode_schedule_file(&with).unwrap();
    assert_eq!(chain_node::release_schedule::import_hash_of(&e[5]), Some(keccak256(&bytes)));
    assert_eq!(Schedule::new(e, NID).check(), Vec::<String>::new());
}

/// The devnet's own path with both import files (`devnet init --chain
/// --import-file --waves-file` at `--rule-day 2=+1 .. 7=+6`): files() sets
/// row 6's `importFileHash` and row 7's `wavesImportFileHash`, each its
/// file's keccak256, in a release schedule a node takes. The waves file
/// without the identities file is refused first, in the flags' words; the
/// identities file alone still goes, row 7's hash left as the entry has it.
#[test]
fn files_takes_the_import_file_then_the_waves_file() {
    use chain_node::release_schedule::{import_hash_of, waves_hash_of};
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let bls = chain_node::bls::KeysBls::new();
    let mut inp = inputs(&[grant("a", 1, 1), grant("b", 2, 1)]);
    inp.rule_days = vec![(2, 1), (3, 2), (4, 3), (5, 4), (6, 5), (7, 6)];
    inp.import_file = Some(b"an identities file".to_vec());
    inp.waves_file = Some(b"a waves file".to_vec());
    let f = files(&inp, &bls).unwrap();
    let e = decode_schedule_file(f.release_schedule.as_deref().expect("a release schedule")).unwrap();
    assert_eq!(e.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(import_hash_of(&e[5]), Some(keccak256(b"an identities file")));
    assert_eq!(waves_hash_of(&e[6]), Some(keccak256(b"a waves file")));
    assert_eq!(Schedule::new(e, f.network_id).check(), Vec::<String>::new());
    let alone = files(&Inputs { import_file: None, ..inp.clone() }, &bls).unwrap_err();
    assert_eq!(alone, WAVES_NEEDS_IMPORT);
    let ids = files(&Inputs { waves_file: None, ..inp }, &bls).unwrap();
    let e = decode_schedule_file(ids.release_schedule.as_deref().unwrap()).unwrap();
    assert_eq!(import_hash_of(&e[5]), Some(keccak256(b"an identities file")));
    assert_eq!(waves_hash_of(&e[6]), Some([0; 32]), "row 7's entry as made: wavesImportFileHash zero");
}

/// Rule version 7 on a devnet's clock: its entry passes 3.2 (`commit_fit`
/// takes the waves import's records too), and `--waves-file` sets its
/// `wavesImportFileHash` to the file's keccak256, beside row 6's
/// `importFileHash`, which `--import-file` sets first (alone the waves hash
/// is refused); the file goes beside the genesis files as `waves`, and a
/// release schedule with no row 7 is refused.
#[test]
fn rule_version_7_fits_a_devnets_clock_and_takes_the_waves_file() {
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let r = rule_v3::launch(&rules(NID, 720, FIRST_DAY + 1).unwrap()).unwrap();
    let (sched, _) = schedule(&r, FIRST_DAY).unwrap();
    let six = release_schedule(&sched, NID, &[(2, 1), (3, 2), (4, 3), (5, 4), (6, 5)], 720).unwrap().unwrap();
    let e = with_waves_file(Some(&six), b"a waves file", NID).unwrap_err();
    assert!(e.contains("registers wavesImportFileHash"), "{e}");
    let days = [(2, 1), (3, 2), (4, 3), (5, 4), (6, 5), (7, 6)];
    let file = release_schedule(&sched, NID, &days, 720).unwrap().expect("a release schedule");
    let entries = decode_schedule_file(&file).unwrap();
    assert_eq!(entries.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7]);
    let s = Schedule::new(entries, NID);
    assert_eq!(s.check(), Vec::<String>::new());
    assert!(s.rules(6).unwrap().commit_rule_holds() && s.rules(6).unwrap().waves());
    let bytes = b"the waves file a node's start check reads".to_vec();
    // The waves hash goes only beside a non-zero importFileHash (3.2 [7],
    // 4.7 rule 2: the file names the identities file), so alone it is
    // refused; the devnet's own path sets the import file first.
    let e = with_waves_file(Some(&file), &bytes, NID).unwrap_err();
    assert!(e.contains("wavesImportFileHash non-zero only beside a non-zero importFileHash"), "{e}");
    let ids = with_import_file(Some(&file), b"an identities file", NID).unwrap();
    let with = with_waves_file(Some(&ids), &bytes, NID).unwrap();
    let e = decode_schedule_file(&with).unwrap();
    assert_eq!(chain_node::release_schedule::import_hash_of(&e[5]), Some(keccak256(b"an identities file")));
    assert_eq!(chain_node::release_schedule::waves_hash_of(&e[6]), Some(keccak256(&bytes)));
    assert_eq!(Schedule::new(e, NID).check(), Vec::<String>::new());
    assert!(chain_node::genesis::IMPORT_FILES.contains(&WAVES));
    let d = dir("waves-file");
    let nodes: Vec<PathBuf> = (0..2).map(|i| d.join(format!("node-{i}"))).collect();
    let m = made();
    write(&d, &Made { waves: Some(bytes.clone()), ..m.clone() }, 720, &nodes).unwrap();
    for n in &nodes {
        assert_eq!(std::fs::read(node_genesis_dir(n).join(WAVES)).unwrap(), bytes);
    }
    let g: Value =
        serde_json::from_str(&std::fs::read_to_string(devnet_chain_dir(&d).join("genesis.json")).unwrap()).unwrap();
    assert_eq!(g["wavesImportFileHash"].as_str(), Some(hex(&keccak256(&bytes)).as_str()));
    write(&d, &m, 720, &nodes).unwrap();
    assert!(!node_genesis_dir(&nodes[0]).join(WAVES).exists(), "a relaunch without the file leaves none");
    let _ = std::fs::remove_dir_all(&d);
}

/// `--eth-input`'s JSON (`EthDevnet`): read, written back as read, and set
/// into the row's entry at each key's width; a name the row has not, a hash
/// out of shape and a value too wide are refused. Without a rule day for
/// the rule version that registers ethStart there is no entry to set.
#[test]
fn a_devnets_own_ethereum_goes_into_the_row_that_registers_eth_start() {
    use chain_tx::params as k;
    let text = format!(
        "{{\"ethStart\": {{\"number\": 96, \"hash\": \"0x{}\", \"timestamp\": 1795000192}}, \"ethChainId\": 65290, \
         \"set\": {{\"ethProofKeepMs\": 3600000, \"ethGridBlocks\": 8}}}}",
        "ab".repeat(32)
    );
    let x = EthDevnet::parse(text.as_bytes()).unwrap();
    assert_eq!((x.start.number, x.start.hash, x.start.timestamp, x.chain_id), (96, [0xab; 32], 1_795_000_192, 65_290));
    assert_eq!(x.set, vec![(k::ETH_PROOF_KEEP_MS, 3_600_000), (k::ETH_GRID_BLOCKS, 8)]);
    assert_eq!(EthDevnet::from_json(&x.to_json()).unwrap(), x, "written back as read");

    let row = chain_tx::eth_input::entry_params();
    let e = chain_tx::schedule::Entry::new(13, row.clone(), 1_000, 2_000);
    assert!(EthDevnet::registers(&e));
    assert!(!EthDevnet::registers(&chain_tx::schedule::Entry::new(2, Vec::new(), 1_000, 2_000)));
    let set = x.apply(&e).unwrap();
    assert_eq!((set.rule_version, set.activation_slot, set.activation_time_ms), (13, 1_000, 2_000));
    let get = |key: u16| set.params.iter().find(|(p, _)| *p == key).unwrap().1.clone();
    assert_eq!(get(k::ETH_START), k::encode_eth_start(&x.start));
    for (key, value) in [(k::ETH_CHAIN_ID, 65_290u64), (k::ETH_PROOF_KEEP_MS, 3_600_000), (k::ETH_GRID_BLOCKS, 8)] {
        let w = k::key_type(key).unwrap().width();
        let before = row.iter().find(|(p, _)| *p == key).unwrap().1.len();
        assert_eq!((get(key).len(), w), (before, before), "key 0x{key:04X} at its width");
        assert_eq!(get(key).iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)), value);
    }
    assert_eq!(get(k::ETH_HEADER_KEEP_MS), row.iter().find(|(p, _)| *p == k::ETH_HEADER_KEEP_MS).unwrap().1);
    assert_eq!(set.params.iter().map(|(p, _)| *p).collect::<Vec<_>>(), row.iter().map(|(p, _)| *p).collect::<Vec<_>>());

    for (bad, why) in [
        (text.replace("ethGridBlocks", "ethSomething"), "set.ethSomething"),
        (text.replace(&"ab".repeat(32), "ab"), "ethStart.hash"),
        (text.replace("\"ethChainId\": 65290, ", ""), "ethChainId"),
        ("[]".to_string(), "no ethStart"),
    ] {
        let e = EthDevnet::parse(bad.as_bytes()).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }
    let wide = EthDevnet { set: vec![(k::ETH_INPUT_FROZEN, 256)], ..x.clone() };
    assert!(wide.apply(&e).unwrap_err().contains("does not fit"));

    let m = made();
    let e = release_schedule_with(&m.schedule, NID, &[], 720, Some(&x)).unwrap_err();
    assert!(e.contains("--eth-input"), "{e}");
    let e = release_schedule_with(&m.schedule, NID, &[(2, 1)], 720, Some(&x)).unwrap_err();
    assert!(e.contains("--eth-input"), "{e}");
    assert_eq!(release_schedule_with(&m.schedule, NID, &[], 720, None).unwrap(), None);
}
