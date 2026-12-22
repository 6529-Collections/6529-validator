//! Piece files: encrypted at rest, opened only under their own name and
//! password, gone after the term's delete, and no nonce on disk.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use chain_tx::hash::tag;
use champion_keys::msgkey::ServiceKeys;
use champion_keys::sign::{self, KeyShare};
use champion_keys::store::{write_record, ShareStore, ROUND1S_MAGIC};
use champion_keys::wire::{body_cap, Envelope, Kind, ENVELOPE_FIXED_LEN};
use champion_keys::{Error, Session};

const PASSWORD: &[u8] = b"the machine's password file";

fn folder(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("champion-keys-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_piece_file_round_trips_and_opens_only_where_it_belongs() {
    let dir = folder("round-trip");
    let mut rng = common::rng(20);
    let shares = common::create(4, 3, 20);
    let champion = [0x29; 32];
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();

    let path = store.save(&champion, 1, &shares[2], &mut rng).unwrap();
    assert!(path.ends_with("seat-2.piece"));
    assert_eq!(files_under(&dir), vec![path.clone()], "no temporary file left");
    let back = store.load(&champion, 1, 2).unwrap();
    assert_eq!(back.seat(), 2);
    assert_eq!(back.group_key(), shares[2].group_key());

    // Nothing of the share is in the clear in the file.
    let file = fs::read(&path).unwrap();
    let plain = shares[2].to_bytes().unwrap();
    for window in plain.chunks(16).filter(|c| c.len() == 16) {
        assert!(!contains(&file, window));
    }

    // The share read back signs with the others.
    let tx_id = tag("signed with a share read from disk");
    let signers: [&KeyShare; 3] = [&shares[0], &shares[1], &back];
    let sig = common::sign_with(&signers, &tx_id, &mut rng).unwrap();
    chain_tx::sig::verify_ed25519(&back.group_key(), &tx_id, &sig).unwrap();

    // Another password, a changed byte, or the file under another seat's or
    // another term's name: it does not open.
    assert!(ShareStore::with_cost(&dir, b"another password", 10).unwrap().load(&champion, 1, 2).is_err());
    let mut changed = file.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    fs::write(&path, &changed).unwrap();
    assert!(store.load(&champion, 1, 2).is_err());
    fs::write(&path, &file).unwrap();
    assert!(store.load(&champion, 1, 2).is_ok());
    fs::write(store.path(&champion, 1, 3), &file).unwrap();
    assert!(store.load(&champion, 1, 3).is_err(), "seat 2's file under seat 3's name");
    fs::create_dir_all(store.term_dir(&champion, 2)).unwrap();
    fs::write(store.path(&champion, 2, 2), &file).unwrap();
    assert!(store.load(&champion, 2, 2).is_err(), "term 1's file under term 2's name");
    assert!(store.load(&[0x30; 32], 1, 2).is_err(), "no such champion");

    let _ = fs::remove_dir_all(&dir);
}

/// The files of one term share their salt, so a node that restarts opens
/// all of them with one scrypt run, not one a seat; another term's files
/// have a salt of their own.
#[test]
fn a_term_s_files_share_a_salt_and_open_after_a_restart_with_one_scrypt_run() {
    let dir = folder("one-salt");
    let mut rng = common::rng(22);
    let shares = common::create(4, 3, 22);
    let champion = [0x29; 32];
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let first = store.save(&champion, 1, &shares[0], &mut rng).unwrap();
    let second = store.save(&champion, 1, &shares[1], &mut rng).unwrap();
    let next_term = store.save(&champion, 2, &shares[2], &mut rng).unwrap();
    let salt = |p: &Path| fs::read(p).unwrap()[9..41].to_vec();
    assert_eq!(salt(first.as_path()), salt(second.as_path()), "one salt a term");
    assert_ne!(salt(first.as_path()), salt(next_term.as_path()), "another term, another salt");
    assert_eq!(store.scrypt_runs(), 2, "one a term");

    let restarted = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    assert_eq!(restarted.load(&champion, 1, 0).unwrap().seat(), 0);
    assert_eq!(restarted.load(&champion, 1, 1).unwrap().seat(), 1);
    assert_eq!(restarted.scrypt_runs(), 1, "both of term 1's files with one run");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_term_s_delete_leaves_nothing() {
    let dir = folder("delete");
    let mut rng = common::rng(21);
    let shares = common::create(4, 3, 21);
    let champion = [0x29; 32];
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    for share in &shares {
        store.save(&champion, 1, share, &mut rng).unwrap();
    }
    store.save(&champion, 2, &shares[0], &mut rng).unwrap();
    assert_eq!(files_under(&dir).len(), 5);

    // A signing round in between writes nothing: nonces stay in memory.
    let tx_id = tag("a round before the delete");
    let (nonces, _) = sign::commit(&shares[0], &tx_id, &mut rng).unwrap();
    assert_eq!(files_under(&dir).len(), 5);
    assert_eq!(nonces.seat(), 0);

    assert_eq!(store.delete_term(&champion, 1).unwrap(), 4);
    assert!(!store.term_dir(&champion, 1).exists());
    assert!(store.load(&champion, 1, 0).is_err());
    assert_eq!(files_under(&dir).len(), 1, "term 2's file stays");
    assert_eq!(store.delete_term(&champion, 1).unwrap(), 0, "deleting twice is no error");
    assert_eq!(store.delete_term(&champion, 2).unwrap(), 1);
    assert!(files_under(&dir).is_empty());
    assert!(!store.term_dir(&champion, 2).parent().unwrap().exists(), "the champion's folder goes with its last term");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_file_naming_a_huge_scrypt_cost_is_refused_unread() {
    let dir = folder("cost");
    let mut rng = common::rng(22);
    let shares = common::create(4, 3, 22);
    let champion = [0x29; 32];
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let path = store.save(&champion, 1, &shares[1], &mut rng).unwrap();
    let mut file = fs::read(&path).unwrap();
    file[8] = 40;
    fs::write(&path, &file).unwrap();
    assert!(store.load(&champion, 1, 1).is_err());
    assert!(ShareStore::with_cost(&dir, PASSWORD, 9).is_err());
    assert!(ShareStore::with_cost(&dir, PASSWORD, 21).is_err());
    let _ = fs::remove_dir_all(&dir);
}

/// The signing service's two keys and its record: written before the
/// record goes out, read back after a restart, encrypted at rest, and
/// opened only under their own network's name and the machine's password.
#[test]
fn the_service_keys_open_after_a_restart_only_under_their_network() {
    let dir = folder("service-keys");
    let mut rng = common::rng(23);
    let network = [0x65; 32];
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    assert!(store.load_service_keys(&network).unwrap().is_none(), "none before the first start");

    let keys = ServiceKeys::generate(&mut rng);
    let path = store.save_service_keys(&network, &keys, &mut rng).unwrap();
    let record = store.save_record(&network, &[0x07; 32], &[0xab; 200]).unwrap();
    assert_eq!(files_under(&dir).len(), 2, "no temporary file left");
    assert_eq!(fs::read(&record).unwrap(), vec![0xab; 200]);
    store.save_service_keys(&network, &keys, &mut rng).unwrap();
    assert_eq!(files_under(&dir).len(), 2);
    assert_eq!(store.scrypt_runs(), 1, "writing the keys again reuses the file's salt");

    // Nothing of the two secrets is in the clear in the file.
    let file = fs::read(&path).unwrap();
    let plain = keys.to_bytes();
    for window in plain.chunks(16) {
        assert!(!contains(&file, window));
    }

    let restarted = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let back = restarted.load_service_keys(&network).unwrap().unwrap();
    assert_eq!(back.message_key().public(), keys.message_key().public());
    assert_eq!(back.enc_key().public(), keys.enc_key().public());

    // Another password, or the file under another network's name, fails.
    assert!(ShareStore::with_cost(&dir, b"another password", 10).unwrap().load_service_keys(&network).is_err());
    let other = [0x66; 32];
    fs::copy(&path, restarted.service_keys_path(&other)).unwrap();
    assert!(restarted.load_service_keys(&other).is_err());

    // The copy kept where no secret is: the same bytes under the same name.
    let copy = write_record(&dir.join("records"), &network, &[0x07; 32], &[0xab; 200]).unwrap();
    assert_eq!(copy.file_name(), record.file_name());
    assert_eq!(fs::read(&copy).unwrap(), vec![0xab; 200]);
    assert!(!copy.with_extension("rec.new").exists());

    let _ = fs::remove_dir_all(&dir);
}

/// The first write into a store whose folder isn't there yet makes it and
/// every missing folder above it, each synced into its parent; later
/// writes into the made folders work as before.
#[test]
fn the_first_write_makes_the_missing_folders() {
    let dir = folder("new-folders");
    let data = dir.join("data").join("devnet");
    let mut rng = common::rng(25);
    let network = [0x65; 32];
    let store = ShareStore::with_cost(data.join("pieces"), PASSWORD, 10).unwrap();
    assert!(!dir.exists());

    let keys = ServiceKeys::generate(&mut rng);
    let path = store.save_service_keys(&network, &keys, &mut rng).unwrap();
    assert!(path.starts_with(data.join("pieces")) && path.is_file());
    let copy = write_record(&data.join("records"), &network, &[0x07; 32], &[0xab; 200]).unwrap();
    assert!(copy.is_file());
    let shares = common::create(4, 3, 25);
    let piece = store.save(&[0x29; 32], 1, &shares[0], &mut rng).unwrap();
    assert!(piece.is_file());

    store.save_service_keys(&network, &keys, &mut rng).unwrap();
    assert!(store.load_service_keys(&network).unwrap().is_some());
    assert_eq!(store.load(&[0x29; 32], 1, 0).unwrap().seat(), 0);

    let _ = fs::remove_dir_all(&dir);
}

/// A record without its keys file means the keys were lost: the start
/// fails rather than make new keys, which would publish a second record
/// for the same validator key.
#[test]
fn a_record_without_its_keys_file_stops_the_start() {
    let dir = folder("lost-keys");
    let copies = dir.join("records");
    let mut rng = common::rng(24);
    let network = [0x65; 32];
    let key_id = [0x07; 32];
    let store = ShareStore::with_cost(dir.join("pieces"), PASSWORD, 10).unwrap();

    // The first start: no keys and no record, so new keys.
    let (keys, read_back) = store.open_service_keys(&network, &copies, &mut rng).unwrap();
    assert!(!read_back);
    let keys_file = store.save_service_keys(&network, &keys, &mut rng).unwrap();
    store.save_record(&network, &key_id, &[0xab; 200]).unwrap();
    write_record(&copies, &network, &key_id, &[0xab; 200]).unwrap();

    // A restart reads them back.
    let (back, read_back) = store.open_service_keys(&network, &copies, &mut rng).unwrap();
    assert!(read_back);
    assert_eq!(back.message_key().public(), keys.message_key().public());
    assert_eq!(back.enc_key().public(), keys.enc_key().public());

    // The keys file lost: its record beside it stops the start, and so does
    // the copy alone.
    fs::remove_file(&keys_file).unwrap();
    assert!(store.open_service_keys(&network, &copies, &mut rng).is_err());
    fs::remove_file(store.record_path(&network, &key_id)).unwrap();
    assert!(store.open_service_keys(&network, &copies, &mut rng).is_err(), "the copy alone stops it too");

    // Another network's records don't count, and a record being written
    // (its new name only) is no record yet.
    let (_, read_back) = store.open_service_keys(&[0x66; 32], &copies, &mut rng).unwrap();
    assert!(!read_back);
    fs::remove_dir_all(&copies).unwrap();
    let partial = store.record_path(&network, &key_id).with_extension("rec.new");
    fs::write(&partial, [0xab; 10]).unwrap();
    assert!(!store.open_service_keys(&network, &copies, &mut rng).unwrap().1);

    let _ = fs::remove_dir_all(&dir);
}

/// A round 1s file longer than the largest round 1 of every seat is refused
/// before it is read in full, whatever it holds: here the right first bytes
/// and count, and zeros past the cap.
#[test]
fn a_round_1s_file_over_its_cap_is_refused() {
    let dir = folder("round1s-cap");
    let (network, champion) = ([0x65; 32], [0x29; 32]);
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let cap = 10 + 16 * (4 + ENVELOPE_FIXED_LEN + body_cap(Kind::Round1, 16, 11));
    let path = store.round1s_path(&network, &champion, 1);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = ROUND1S_MAGIC.to_vec();
    file.extend_from_slice(&16u16.to_be_bytes());
    file.resize(cap + 1, 0);
    fs::write(&path, &file).unwrap();
    let refused = Error::Malformed("round 1s file: longer than the largest round 1 of every seat");
    assert_eq!(store.load_round1s(&network, &champion, 1, 16, 11), Err(refused));

    let _ = fs::remove_dir_all(&dir);
}

/// A save of round 1s that fails leaves the last attempt's file as it was:
/// here a folder where the new file goes stops the save of attempt 3, and
/// the round 1s read back are still attempt 2's. So the mark doesn't move,
/// and a restarted node starts at attempt 3, whose round 1s never went out.
#[test]
fn a_failed_round_1s_save_leaves_the_last_attempts_file() {
    let dir = folder("round1s-failed-save");
    let (network, champion) = ([0x65; 32], [0x29; 32]);
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let keys = ServiceKeys::generate(&mut common::rng(25));
    let round1s = |attempt: u32| -> Vec<Envelope> {
        let session = Session { network_id: network, champion_id: champion, term: 1, attempt };
        [1, 5].map(|s| Envelope::new(session, Kind::Round1, s, vec![7; 8], &keys.message_key()).unwrap()).to_vec()
    };
    let two = round1s(2);
    let path = store.save_round1s(&two).unwrap();
    fs::create_dir(path.with_extension("sent.new")).unwrap();
    assert!(store.save_round1s(&round1s(3)).is_err());
    assert_eq!(store.load_round1s(&network, &champion, 1, 16, 11).unwrap(), two);

    let _ = fs::remove_dir_all(&dir);
}

/// A round 1s file at exactly its cap loads: a round 1 at the largest body
/// for every one of 16 seats, as the node writes it. A cap set too small,
/// or one that refuses a file at the cap, would stop the service on a file
/// of its own.
#[test]
fn a_round_1s_file_at_its_cap_loads() {
    let dir = folder("round1s-at-cap");
    let (network, champion) = ([0x65; 32], [0x29; 32]);
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let keys = ServiceKeys::generate(&mut common::rng(26));
    let session = Session { network_id: network, champion_id: champion, term: 1, attempt: 4 };
    let body = vec![7; body_cap(Kind::Round1, 16, 11)];
    let full: Vec<Envelope> =
        (0..16).map(|s| Envelope::new(session, Kind::Round1, s, body.clone(), &keys.message_key()).unwrap()).collect();
    let path = store.save_round1s(&full).unwrap();
    let longest = full[0].encode().unwrap().len();
    assert_eq!(fs::metadata(&path).unwrap().len(), u64::try_from(10 + 16 * (4 + longest)).unwrap());
    assert_eq!(store.load_round1s(&network, &champion, 1, 16, 11).unwrap(), full);

    let _ = fs::remove_dir_all(&dir);
}

/// A save of round 1s writes its new file over whole. Here a save cut short
/// after it wrote its new file, of three round 1s for attempt 2, left that
/// file behind, and the next save, of one round 1 for attempt 3, is
/// shorter, as a node deals no round 1 for a seat out for the term. The
/// file read back holds that one round 1 and nothing after it.
#[test]
fn a_round_1s_save_writes_over_a_longer_file_a_save_cut_short_left() {
    let dir = folder("round1s-longer-left");
    let (network, champion) = ([0x65; 32], [0x29; 32]);
    let store = ShareStore::with_cost(&dir, PASSWORD, 10).unwrap();
    let keys = ServiceKeys::generate(&mut common::rng(27));
    let round1s = |attempt: u32, seats: &[u16]| -> Vec<Envelope> {
        let session = Session { network_id: network, champion_id: champion, term: 1, attempt };
        seats
            .iter()
            .map(|s| Envelope::new(session, Kind::Round1, *s, vec![7; 8], &keys.message_key()).unwrap())
            .collect()
    };
    let path = store.save_round1s(&round1s(2, &[1, 5, 9])).unwrap();
    let left = path.with_extension("sent.new");
    fs::copy(path, &left).unwrap();
    let one = round1s(3, &[1]);
    store.save_round1s(&one).unwrap();
    assert_eq!(store.load_round1s(&network, &champion, 1, 16, 11).unwrap(), one);
    assert!(!left.exists());

    let _ = fs::remove_dir_all(&dir);
}
