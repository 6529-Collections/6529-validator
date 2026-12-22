//! 6529.io's frozen cloud-init-v1.sh depends on this line (see
//! ops/docs/validator-download-page.md in the frontend repo, "What v1
//! depends on"). Once the .deb is installed, the script sets up a new cloud
//! server with it, as root:
//!
//! ```text
//! cd /
//! runuser -u validator6529 -- validator init --data-dir /var/lib/6529-validator \
//!     --mode datacenter --ui-bind 127.0.0.1:6530 --force
//! systemctl restart 6529-validator
//! ```
//!
//! A published script never changes: servers check it against the SHA-256
//! their holders copied. So every release takes this line as it is. Here
//! the program runs it on a folder the .deb's first install set up, then
//! again, as a holder who runs the script again does: both runs succeed,
//! and the second changes nothing but config.toml, which keeps the peers
//! added and names the same keystore password, with data-center mode and
//! the page at 127.0.0.1:6530. CI's Linux job runs the line as the
//! service's account and restarts the service
//! (packaging/scripts/deb_stop_smoke.py).

use node_api::config::Mode;
use node_api::{Config, DataDir};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// cloud-init-v1.sh's line after `validator`, word for word, in a folder
/// of the test's own in place of /var/lib/6529-validator.
fn v1_init(data: &str) -> [&str; 8] {
    ["init", "--data-dir", data, "--mode", "datacenter", "--ui-bind", "127.0.0.1:6530", "--force"]
}

fn validator(args: &[&str]) -> Output {
    // The script runs it from `/`; Windows has no such folder.
    let cwd = if cfg!(unix) { PathBuf::from("/") } else { std::env::temp_dir() };
    Command::new(env!("CARGO_BIN_EXE_validator"))
        .args(args)
        .current_dir(cwd)
        .env_remove("VALIDATOR_DATA_DIR")
        .env_remove("SUDO_USER")
        .stdin(Stdio::null())
        .output()
        .expect("the validator program runs")
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Every file in the data folder but config.toml, with its bytes: the
/// keys, their signer state, the keystore password and anything else.
fn all_but_config(data: &DataDir) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![data.root().to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else if p != data.config() {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// The keystore password config.toml names, as the node reads it.
fn password(data: &DataDir, c: &Config) -> Vec<u8> {
    std::fs::read(data.password(&c.keys.password_file)).expect("the password file config.toml names")
}

/// What the line sets: data-center mode, as the holder chose it (no record
/// of a mode chosen by itself), with the page at 127.0.0.1:6530.
fn set_by_the_line(data: &DataDir) -> Config {
    let c = Config::load(&data.config()).expect("config.toml reads back");
    assert_eq!(c.mode, Mode::Rack, "data-center mode");
    assert_eq!(c.ui.bind.as_deref(), Some("127.0.0.1:6530"), "the page at 127.0.0.1:6530");
    assert!(!data.mode_auto().exists(), "a mode the holder chose");
    c
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_cloud_scripts_init_line_runs_twice_and_keeps_what_the_folder_holds() {
    let tmp = Dir(std::env::temp_dir().join(format!("validator-cloud-init-v1-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    std::fs::create_dir_all(&tmp.0).unwrap();
    let path = tmp.0.join("6529-validator");
    let d = path.to_str().unwrap();
    let data = DataDir::new(&path);

    // The .deb's first install runs this before the script does
    // (packaging/deb/postinst). On a cloud server --mode auto chooses
    // data-center mode by itself and records it; the record is written here
    // by hand, since the machine running the test may be no cloud server.
    let postinst = validator(&["init", "--data-dir", d, "--mode", "auto"]);
    assert!(postinst.status.success(), "the postinst's init: {}", said(&postinst));
    std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();

    let first = validator(&v1_init(d));
    assert!(first.status.success(), "the first run: {}", said(&first));
    set_by_the_line(&data);

    // What the folder holds when the line runs again: a key with its
    // signer state, and a peer the holder added.
    let keygen = validator(&["keygen", "--data-dir", d, "--label", "cloud server"]);
    assert!(keygen.status.success(), "keygen: {}", said(&keygen));
    let id = p2p::Keypair::generate_ed25519().public().to_peer_id().to_base58();
    let peer = format!("friend=/ip4/198.51.100.7/tcp/4001/p2p/{id}");
    let added = validator(&["peers", "add", &peer, "--data-dir", d]);
    assert!(added.status.success(), "peers add: {}", said(&added));
    let before = all_but_config(&data);
    for (dir, what) in [(data.keys(), "a key"), (data.signer(), "its signer state")] {
        assert!(before.keys().any(|p| p.starts_with(&dir)), "keygen made {what}");
    }
    let secret = password(&data, &Config::load(&data.config()).unwrap());

    let again = validator(&v1_init(d));
    assert!(again.status.success(), "the second run: {}", said(&again));
    let c = set_by_the_line(&data);
    assert_eq!(all_but_config(&data), before, "no file but config.toml changes, and none is added");
    assert_eq!(password(&data, &c), secret, "config.toml names the same keystore password");
    assert_eq!(c.p2p.bootstrap.iter().filter(|b| **b == peer).count(), 1, "the peer added is kept, once");
}
