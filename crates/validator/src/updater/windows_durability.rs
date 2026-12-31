use super::{read_kept, write_whole, Kept, STATE_FILE};
use std::fs;
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

#[test]
fn a_state_replacement_with_an_open_reader_survives_reopening_and_retry() {
    let mut id = [0; 12];
    getrandom::getrandom(&mut id).unwrap();
    let own = std::env::temp_dir().join(format!("validator-state-{}", releases::hex(&id)));
    fs::create_dir(&own).unwrap();

    let before = Kept { floor: 41, unnamed_runs: 2, ..Kept::default() };
    let after = Kept { floor: 42, ..Kept::default() };
    let first = serde_json::to_vec_pretty(&before).unwrap();
    let second = serde_json::to_vec_pretty(&after).unwrap();
    let path = own.join(STATE_FILE);
    write_whole(&own, STATE_FILE, &first).unwrap();

    // An existing reader shares read access only. Windows can refuse the
    // replacement while the handle is open. Either outcome must leave a
    // complete state at the published path.
    let mut reader = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
    let replaced = write_whole(&own, STATE_FILE, &second);
    let mut original = Vec::new();
    reader.read_to_end(&mut original).unwrap();
    drop(reader);
    assert_eq!(original, first);

    let trust = releases::testing::historical_trust(&[]);
    let expected = if replaced.is_ok() { &after } else { &before };
    assert_eq!(&read_kept(&own, trust, 0), expected);
    assert_eq!(fs::read(&path).unwrap(), serde_json::to_vec_pretty(expected).unwrap());

    write_whole(&own, STATE_FILE, &second).unwrap();
    assert_eq!(read_kept(&own, trust, 0), after);
    assert_eq!(fs::read(&path).unwrap(), second);
    fs::remove_dir_all(own).unwrap();
}
