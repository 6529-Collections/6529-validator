//! `grant draft --out -` and `grant import --signature-file -`, run as the
//! program (B57). A .deb keeps the validator's data in
//! /var/lib/6529-validator, which only the service's account may read, so a
//! holder runs the grant commands as that account (`sudo -u validator6529`).
//! That account may not write the typed data into the holder's folder or
//! read a signature saved there; the holder's own shell does both, through
//! standard output and standard input:
//!
//! ```text
//! sudo -u validator6529 validator grant draft --data-dir /var/lib/6529-validator ... --out - > grant.json
//! sudo -u validator6529 validator grant import --data-dir /var/lib/6529-validator ... --signature-file - < sig.txt
//! ```
//!
//! Here one account plays both parts: the folder the command runs in is
//! one it may not write (on Unix), as the holder's home is for the
//! service's account. CI's Linux job runs the same commands with the real
//! accounts and sudo (packaging/scripts/grant_smoke.sh). `grant phone` from
//! a script, which prints the `grant import` line to finish with, is run
//! here too.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const WALLET_SECRET: [u8; 32] = [0x42; 32];
const REF_BLOCK: &str = "24000000:0x1111111111111111111111111111111111111111111111111111111111111111";

fn validator(args: &[&str], cwd: &Path, stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_validator"));
    // Not through sudo: `grant phone` prints the import line for the account sudo ran it as.
    c.args(args).current_dir(cwd).env_remove("VALIDATOR_DATA_DIR").env_remove("SUDO_USER");
    c.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().expect("the validator program runs");
    if let Some(input) = stdin {
        child.stdin.take().expect("stdin").write_all(input).expect("write stdin");
    }
    child.wait_with_output().expect("the validator program ends")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.0.join("home"), std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_typed_data_and_the_signature_go_through_the_holders_shell() {
    let tmp = Dir(std::env::temp_dir().join(format!("validator-grant-shell-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    let home = tmp.0.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let data = tmp.0.join("data");
    let d = data.to_str().unwrap();
    let account = keys::eip712::address_of_secret(&WALLET_SECRET).unwrap().to_string();

    let init = validator(&["init", "--data-dir", d, "--mode", "home"], &home, None);
    assert!(init.status.success(), "init: {}", text(&init.stderr));
    let keygen = validator(&["keygen", "--data-dir", d, "--label", "closet pi", "--json"], &home, None);
    assert!(keygen.status.success(), "keygen: {}", text(&keygen.stderr));

    // The holder's folder, which the validator's account may not write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    let unwritable = std::fs::write(home.join("probe"), b"x").is_err();
    let draft_args = [
        "grant",
        "draft",
        "--data-dir",
        d,
        "--account",
        account.as_str(),
        "--ref-block",
        REF_BLOCK,
        "--auth-version",
        "1",
    ];

    // Before: `--out grant.json` fails there, and says what to do instead.
    if unwritable {
        let mut args = draft_args.to_vec();
        args.extend(["--out", "grant.json"]);
        let o = validator(&args, &home, None);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
        assert!(text(&o.stderr).contains("--out - > FILE saves it through your shell"), "{}", text(&o.stderr));
    }

    // `--out -`: standard output is the typed data and nothing else.
    let mut args = draft_args.to_vec();
    args.extend(["--out", "-"]);
    let o = validator(&args, &home, None);
    assert!(o.status.success(), "draft --out -: {}", text(&o.stderr));
    let typed: serde_json::Value = serde_json::from_slice(&o.stdout).expect("standard output is the typed data alone");
    assert_eq!(typed["primaryType"], "ValidatorGrant");
    assert_eq!(typed["message"]["account"].as_str().map(str::to_lowercase), Some(account.to_lowercase()));
    assert_eq!(typed["message"]["keys"].as_array().map(Vec::len), Some(1), "the one key held");
    let said = text(&o.stderr);
    assert!(said.contains("Grant draft for "), "the account, version and keys on standard error: {said}");
    assert!(said.contains("cast wallet sign --ledger --data --from-file FILE"), "{said}");
    let digest = said
        .lines()
        .find_map(|l| l.strip_prefix("Digest the wallet signs: "))
        .expect("the digest on standard error")
        .trim()
        .to_string();

    // `--out -` with `--json` would mix the two.
    let mut args = draft_args.to_vec();
    args.extend(["--out", "-", "--json"]);
    assert_eq!(validator(&args, &home, None).status.code(), Some(2));

    // The wallet signs; the holder's shell hands the signature over.
    let mut b = [0u8; 32];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[2 + 2 * i..4 + 2 * i], 16).unwrap();
    }
    let sig = keys::eip712::sign(&WALLET_SECRET, &b).unwrap();
    let sig_txt = format!("0x{}\n", hex(&sig));
    let o = validator(
        &["grant", "import", "--data-dir", d, "--account", account.as_str(), "--signature-file", "-"],
        &home,
        Some(sig_txt.as_bytes()),
    );
    assert!(o.status.success(), "import --signature-file -: {}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains(" signed the authorization, and each key's proof checks."), "{}", text(&o.stdout));
}

/// Windows: PowerShell as Administrator starts in C:\Windows\System32, so
/// the page names each file in the Downloads folder:
/// `--out "$HOME\Downloads\grant.json"`, `--signature-file
/// "$HOME\Downloads\sig.txt"`. PowerShell fills the variable in, and the
/// program gets one argument, the whole path, spaces and all. Here a
/// folder with a space in its name stands for the holder's, and on Windows
/// PowerShell itself expands a variable in the same quotes.
#[test]
fn the_files_are_named_by_their_whole_path_as_powershell_gives_it() {
    let tmp = Dir(std::env::temp_dir().join(format!("validator-grant-path-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    let downloads = tmp.0.join("A Holder").join("Downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    let data = tmp.0.join("data");
    let d = data.to_str().unwrap();
    let account = keys::eip712::address_of_secret(&WALLET_SECRET).unwrap().to_string();
    let elsewhere = tmp.0.join("System32");
    std::fs::create_dir_all(&elsewhere).unwrap();
    assert!(validator(&["init", "--data-dir", d, "--mode", "home"], &elsewhere, None).status.success());
    assert!(validator(&["keygen", "--data-dir", d, "--label", "office pc"], &elsewhere, None).status.success());

    let grant = downloads.join("grant.json");
    let o = validator(
        &[
            "grant",
            "draft",
            "--account",
            account.as_str(),
            "--ref-block",
            REF_BLOCK,
            "--auth-version",
            "1",
            "--out",
            grant.to_str().unwrap(),
            "--data-dir",
            d,
        ],
        &elsewhere,
        None,
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    let typed: serde_json::Value = serde_json::from_slice(&std::fs::read(&grant).unwrap()).unwrap();
    assert_eq!(typed["primaryType"], "ValidatorGrant");
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing written where the shell started");
    let digest = text(&o.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Digest the wallet signs: ").map(str::to_string))
        .expect("the digest");
    let mut b = [0u8; 32];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[2 + 2 * i..4 + 2 * i], 16).unwrap();
    }
    let sig = downloads.join("sig.txt");
    std::fs::write(&sig, format!("0x{}\n", hex(&keys::eip712::sign(&WALLET_SECRET, &b).unwrap()))).unwrap();
    let o = validator(
        &["grant", "import", "--account", account.as_str(), "--signature-file", sig.to_str().unwrap(), "--data-dir", d],
        &elsewhere,
        None,
    );
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));

    // PowerShell, as the page's line is typed: a variable inside double
    // quotes, the folder's name with a space.
    #[cfg(windows)]
    {
        let ps = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                r#"& $env:V grant draft --account $env:A --ref-block $env:R --auth-version 2 --out "$env:H\Downloads\grant.json" --data-dir $env:D; exit $LASTEXITCODE"#,
            ])
            .env("V", env!("CARGO_BIN_EXE_validator"))
            .env("A", &account)
            .env("R", REF_BLOCK)
            .env("H", tmp.0.join("A Holder"))
            .env("D", d)
            .current_dir(&elsewhere)
            .stdin(Stdio::null())
            .output();
        if let Ok(o) = ps {
            assert!(o.status.success(), "PowerShell: {}{}", text(&o.stdout), text(&o.stderr));
            let again: serde_json::Value = serde_json::from_slice(&std::fs::read(&grant).unwrap()).unwrap();
            assert_eq!(again["message"]["authVersion"], "2", "PowerShell's line wrote the same file: {again}");
        }
    }
}

/// `grant phone` from a script, standard input no terminal: the draft as a
/// QR code and a link to sign on a phone, the key code to check there, and
/// the `grant import` line that finishes it, at once, asking nothing. The
/// line, with the wallet's signature, imports it.
#[test]
fn the_phone_command_prints_the_link_and_the_line_that_finishes_it() {
    let tmp = Dir(std::env::temp_dir().join(format!("validator-grant-phone-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    std::fs::create_dir_all(&tmp.0).unwrap();
    let data = tmp.0.join("data");
    let d = data.to_str().unwrap();
    let account = keys::eip712::address_of_secret(&WALLET_SECRET).unwrap().to_string();
    assert!(validator(&["init", "--data-dir", d, "--mode", "home"], &tmp.0, None).status.success());
    let keygen = validator(&["keygen", "--data-dir", d, "--label", "closet pi", "--json"], &tmp.0, None);
    assert!(keygen.status.success(), "keygen: {}", text(&keygen.stderr));
    let made: serde_json::Value = serde_json::from_slice(&keygen.stdout).unwrap();
    let code = made["code"].as_str().expect("the key code").to_string();

    let o = validator(
        &["grant", "phone", "--data-dir", d, "--account", &account, "--ref-block", REF_BLOCK, "--auth-version", "1"],
        &tmp.0,
        None,
    );
    assert!(o.status.success(), "grant phone: {}{}", text(&o.stdout), text(&o.stderr));
    let said = text(&o.stdout);
    assert!(said.starts_with(&format!("Authorization #1 for {account} is drafted.\n")), "{said}");
    assert!(said.contains("\nScan the QR code below with your phone. If your phone can't read it, open this link"));
    assert!(said.contains(&format!("\nSign only if your phone shows this computer's key {code}.\n")), "{said}");
    // The code last, right above where the question would be.
    assert!(said.contains("\n6529 never starts a DM with you or asks for a seed phrase.\n\n█"), "{said}");
    assert!(!said.contains("Paste the signature") && !said.contains('\x1b'), "no terminal: nothing asked, no colors");

    // The link on its own line, format 1: the 6529 network, the account,
    // one key, this computer's.
    let link =
        said.lines().find(|l| l.starts_with("https://6529.io/validator/authorize#")).expect("the link on its own line");
    let b = base64url(&link[link.find('#').unwrap() + 1..]);
    assert_eq!(&b[..2], &[1, 0], "format 1, the 6529 network");
    assert_eq!(format!("0x{}", hex(&b[2..22])), account.to_lowercase());
    // authVersion 1 and block 24,000,000 in LEB128 (1 and 4 bytes), the hash.
    assert_eq!(&b[22..27], &[0x01, 0x80, 0xec, 0xb8, 0x0b]);
    assert_eq!(&b[59..62], &[1, 0, 1], "one key, this computer's");
    assert_eq!(hex(&b[62 + 44..62 + 48]), code, "its public key ends in its code");
    assert_eq!(b.len(), 62 + 50);

    // The line that finishes it, with the wallet's signature for 0xSIGNATURE.
    let finish =
        said.lines().find_map(|l| l.strip_prefix("  validator grant import --data-dir ")).expect("the import line");
    assert!(finish.ends_with(&format!(" --account {account} --auth-version 1 --signature 0xSIGNATURE")), "{finish}");
    let draft: serde_json::Value =
        serde_json::from_slice(&std::fs::read(data.join("grants").join(format!("{account}-1.json"))).unwrap()).unwrap();
    let digest = draft["digest"].as_str().unwrap();
    let mut h = [0u8; 32];
    for (i, byte) in h.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[2 + 2 * i..4 + 2 * i], 16).unwrap();
    }
    let sig = format!("0x{}", hex(&keys::eip712::sign(&WALLET_SECRET, &h).unwrap()));
    let o = validator(
        &["grant", "import", "--data-dir", d, "--account", &account, "--auth-version", "1", "--signature", &sig],
        &tmp.0,
        None,
    );
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains(" signed the authorization, and each key's proof checks."), "{}", text(&o.stdout));
}

/// A file in `grants/` that can't be parsed is left out of what `grant
/// show` lists and `grant import` looks in, as before, and both now name
/// it on standard error: it may hold a signed authorization. Their
/// standard output and exit codes, and the file, stay as they were. A file
/// a running validator wrote in its own form is left out too, and not
/// named: the validator reads it itself.
#[test]
fn a_file_that_cant_be_read_is_named_by_show_and_import() {
    let tmp = Dir(std::env::temp_dir().join(format!("validator-grant-damaged-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    std::fs::create_dir_all(&tmp.0).unwrap();
    let data = tmp.0.join("data");
    let d = data.to_str().unwrap();
    let account = keys::eip712::address_of_secret(&WALLET_SECRET).unwrap().to_string();
    assert!(validator(&["init", "--data-dir", d, "--mode", "home"], &tmp.0, None).status.success());
    assert!(validator(&["keygen", "--data-dir", d, "--label", "closet pi"], &tmp.0, None).status.success());
    let o = validator(
        &["grant", "draft", "--data-dir", d, "--account", &account, "--ref-block", REF_BLOCK, "--auth-version", "1"],
        &tmp.0,
        None,
    );
    assert!(o.status.success(), "{}", text(&o.stderr));
    // Authorization 3's file as a running validator writes it, signed and
    // sent: not one this command lists, and nothing to warn of.
    let grants = data.join("grants");
    let hash = format!("0x{}", "dd".repeat(32));
    let file = node::api::GrantDraft {
        account: account.clone(),
        auth_version: 3,
        ref_block_number: 99,
        ref_block_hash: format!("0x{}", "ee".repeat(32)),
        keys: vec![],
        typed_data: "{}".into(),
        digest: hash.clone(),
        submitted: Some(hash),
    };
    let theirs = format!("{account}-3.json");
    std::fs::write(grants.join(&theirs), serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    let show = |json: bool| {
        let mut args = vec!["grant", "show", "--data-dir", d];
        if json {
            args.push("--json");
        }
        validator(&args, &tmp.0, None)
    };
    let (before, before_json) = (show(false), show(true));
    assert!(before.status.success() && before_json.status.success(), "{}", text(&before.stderr));
    assert!(!text(&before.stderr).contains("can't be read"), "{}", text(&before.stderr));

    // Authorization 2's file, cut short.
    let one = std::fs::read(grants.join(format!("{account}-1.json"))).unwrap();
    let cut = &one[..one.len() / 2];
    let name = format!("{account}-2.json");
    std::fs::write(grants.join(&name), cut).unwrap();
    let warned = |o: &Output| text(&o.stderr).lines().any(|l| l.starts_with("warning: ") && l.contains(&name));
    for (was, now) in [(&before, show(false)), (&before_json, show(true))] {
        assert_eq!(now.status.code(), was.status.code(), "{}", text(&now.stderr));
        assert_eq!(text(&now.stdout), text(&was.stdout), "the same list");
        assert!(warned(&now), "{}", text(&now.stderr));
        assert!(!text(&now.stderr).contains(&theirs), "{}", text(&now.stderr));
    }

    // Import still finds authorization 1, and names the file too.
    let draft: serde_json::Value = serde_json::from_slice(&one).unwrap();
    let digest = draft["digest"].as_str().unwrap();
    let mut h = [0u8; 32];
    for (i, byte) in h.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[2 + 2 * i..4 + 2 * i], 16).unwrap();
    }
    let sig = format!("0x{}", hex(&keys::eip712::sign(&WALLET_SECRET, &h).unwrap()));
    let o = validator(
        &["grant", "import", "--data-dir", d, "--account", &account, "--auth-version", "1", "--signature", &sig],
        &tmp.0,
        None,
    );
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    assert!(text(&o.stdout).contains(" signed the authorization, and each key's proof checks."), "{}", text(&o.stdout));
    assert!(warned(&o), "{}", text(&o.stderr));
    assert!(!text(&o.stderr).contains(&theirs), "{}", text(&o.stderr));
    assert_eq!(std::fs::read(grants.join(&name)).unwrap(), cut, "the file is as it was");
}

/// Base64url without padding, decoded.
fn base64url(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes() {
        acc = (acc << 6) | A.iter().position(|&x| x == c).expect("a base64url character") as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}
