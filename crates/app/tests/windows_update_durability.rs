//! The staged and retained Windows update files are inert fixture bytes.
//! Each step reopens the on-disk records, without starting the app or Setup.
#![cfg(windows)]

use std::fs;
use std::path::Path;
use validator_app::update::{self, File, Ready};

const NAME: &str = "update-fixture.bin";
const A: &str = "0.1.0-rc.14";
const B: &str = "0.1.0-rc.15";
const C: &str = "0.1.0-rc.16";

fn stage(app: &Path, version: &str) -> File {
    let source = app.join("source.bin");
    fs::write(&source, version.as_bytes()).unwrap();
    let hash = update::sha256_file(&source).unwrap();
    update::stage_installed(app, version, NAME, &hash, &source).unwrap();
    fs::remove_file(source).unwrap();
    File { name: NAME.into(), size: version.len() as u64, sha256: hash }
}

fn retain(app: &Path, from: &str, to: &str, previous: &File) {
    let ready = Ready {
        format: 1,
        version: to.into(),
        name: NAME.into(),
        size: to.len() as u64,
        sha256: "a".repeat(64),
        from: from.into(),
        previous: Some(previous.clone()),
        install: "windows".into(),
    };
    assert_eq!(update::keep_way_back(app, &ready).as_deref(), Ok(from));
}

fn assert_retained(app: &Path, version: &str, expected: &File) {
    let kept = update::kept(app).unwrap();
    assert_eq!(kept.version, version);
    assert_eq!(kept.name, expected.name);
    assert_eq!(kept.sha256.as_ref(), Some(&expected.sha256));
    let path = update::own_dir(app).join("previous").join(kept.name);
    assert_eq!(fs::read(&path).unwrap(), version.as_bytes());
    assert_eq!(update::sha256_file(&path).unwrap(), expected.sha256);
}

#[test]
fn an_interrupted_stage_keeps_the_way_back_until_the_next_completed_update() {
    let mut id = [0; 12];
    getrandom::getrandom(&mut id).unwrap();
    let app = std::env::temp_dir().join(format!("validator-app-stage-{}", releases::hex(&id)));
    fs::create_dir(&app).unwrap();
    let own = update::own_dir(&app);

    let first = stage(&app, A);
    assert_eq!(update::promote_installed(&app, A).as_deref(), Some(A));
    retain(&app, A, B, &first);

    // The copy reached disk before its record did.
    let pending = own.join("installed.new");
    fs::create_dir(&pending).unwrap();
    fs::write(pending.join(NAME), B.as_bytes()).unwrap();
    assert_eq!(update::promote_installed(&app, B), None);
    assert_eq!(fs::read(own.join("installed").join(NAME)).unwrap(), A.as_bytes());
    assert_retained(&app, A, &first);

    let second = stage(&app, B);
    assert_eq!(update::promote_installed(&app, A), None);
    assert_retained(&app, A, &first);
    assert_eq!(update::promote_installed(&app, B).as_deref(), Some(B));
    assert_eq!(update::promote_installed(&app, B), None);
    assert_retained(&app, A, &first);

    retain(&app, B, C, &second);
    assert_retained(&app, B, &second);
    fs::remove_dir_all(app).unwrap();
}
