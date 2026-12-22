//! Rehearse the three December dates on Chain 1 without changing a
//! release date. The final digest comes from a second encoder which checked
//! every joint key's width and value over the actual 0.31.16 history.

use chain_node::release_schedule as rs;
use chain_node::sync::rules::{first_unrun, judge, Ignored, Start};
use chain_tx::hash::hex;
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{check_cut, check_list_entry, decode_schedule_file, encode_schedule_file};
use chain_tx::schedule::{node_schedule, rule_entry, Entry, Schedule};
use sha2::{Digest, Sha256};

const V14: &str = "0xcde034868916c7d4853261e39ce14f5fd31fe9d5c1e3bbc20022e05e1994eb4b";
const V16: &str = "0x6fddc88ad07ec294dffdc5b86f63609c097d2a71dd9266330eb7e7cc6eaadb9e";

struct Cut {
    day: u32,
    slot: u64,
    time_ms: u64,
    expected: &'static str,
}

const OPTIONS: [Cut; 3] = [
    Cut {
        day: 20_807,
        slot: 105_120,
        time_ms: 1_797_724_800_000,
        expected: "0x98cc49004d95c36e69f3371a0b916843e26cfa917edf0b46d5352c49c5805de4",
    },
    Cut {
        day: 20_808,
        slot: 108_000,
        time_ms: 1_797_811_200_000,
        expected: "0x911ceba3a24b6f170ae6ae99b28096658bd88ed70dd936f6894734e188c248e4",
    },
    Cut {
        day: 20_809,
        slot: 110_880,
        time_ms: 1_797_897_600_000,
        expected: "0xfffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769",
    },
];

fn history() -> Vec<Entry> {
    let carried = decode_schedule_file(rs::CARRIED).unwrap();
    for (len, expected) in [(17, V14), (18, V16)] {
        let file = encode_schedule_file(&carried[..len]).unwrap();
        assert_eq!(hex(&Sha256::digest(file)), expected);
    }
    carried[..18].to_vec()
}

fn trial(opt: &Cut) -> Schedule {
    let prior = history();
    let before = Schedule::new(prior.clone(), NET);
    let next = rule_entry(&before, 19, Some(opt.day)).unwrap();
    assert_eq!(next.rule_version, 19);
    assert_eq!((next.activation_slot, next.activation_time_ms), (opt.slot, opt.time_ms));
    assert_eq!(next.params.len(), 52);
    let mut entries = prior;
    entries.push(next);
    node_schedule(&entries, &[], &entries[0], NET).unwrap()
}

#[test]
fn rule_nineteen_files_match_the_independent_encoder() {
    let previous = encode_schedule_file(&history()).unwrap();
    for opt in &OPTIONS {
        let s = trial(opt);
        let file = encode_schedule_file(s.entries()).unwrap();
        assert_eq!(file.len(), 7462);
        assert_eq!(hex(&Sha256::digest(&file)), opt.expected);
        assert_eq!(&file[8..previous.len()], &previous[8..]);
        assert!(check_cut(&file, Some(&previous), &s.entries()[0], NET).is_empty());
        assert_eq!(decode_schedule_file(&file).unwrap().as_slice(), s.entries());
        assert_eq!(s.rules_at(opt.slot - 1).unwrap().version, 18);
        assert_eq!(s.rules_at(opt.slot).unwrap().version, 19);
        assert!(s.rules_at(opt.slot).unwrap().joint_19());
    }
}

#[test]
fn old_nodes_stop_on_the_first_new_slot_even_without_a_block() {
    let history = history();
    let v14 = Schedule::new(history[..17].to_vec(), NET);
    let v16 = Schedule::new(history.clone(), NET);
    let rule18 = Start { rule_version: 18, day: 20_805, slot: 99_360 };
    for opt in &OPTIONS {
        let v17 = trial(opt);
        let mut starts = Vec::new();
        for e in &history[9..] {
            starts.push((e.rule_version, u32::try_from(e.activation_time_ms / DAY_MS).unwrap()));
        }
        assert_eq!(first_unrun(&v16, &starts), None);
        starts.push((19, opt.day));
        let rule19 = Start { rule_version: 19, day: opt.day, slot: opt.slot };
        assert_eq!(first_unrun(&v14, &starts), Some(rule18));
        assert_eq!(first_unrun(&v16, &starts), Some(rule19));
        assert_eq!(first_unrun(&v17, &starts), None);
        assert_eq!(judge(&v16, 19, rule18.day), Err(Ignored::Early));
        assert_eq!(judge(&v17, 19, opt.day + 1), Err(Ignored::Runs));
        for clock in [&v16, &v17] {
            assert_eq!(clock.slot_at_ms(opt.time_ms - 1), Some(opt.slot - 1));
            assert_eq!(clock.slot_at_ms(opt.time_ms), Some(opt.slot));
            assert_eq!(clock.slot_start_ms(opt.slot), Some(opt.time_ms));
        }
    }
}

#[test]
fn six_hours_applies_to_the_compiled_raise_and_never_to_an_extra_list_entry() {
    let prior = history();
    for opt in &OPTIONS {
        let sched = trial(opt);
        let rows = sched.entries();
        let late = opt.time_ms - 6 * 3_600_000;
        let normal = opt.time_ms - (12 * 60 + 45) * 60_000;
        assert_eq!(rs::publish_by(rows, 18, NET), Some(late));
        assert_eq!(rs::publish_by_normal(rows, 18, NET), Some(normal));
        assert!(rs::notice_faults(rows, 18, late, NET).is_empty());
        assert_eq!(rs::notice_faults(rows, 18, late + 1, NET).len(), 1);
        let rejected = check_list_entry(&prior, &[], &rows[18], late, late, NET);
        assert!(rejected.iter().any(|f| f.contains("at least three days")), "{rejected:?}");
    }
}
