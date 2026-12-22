//! `validator keygen` (ARCHITECTURE.md, "The CLI"): a validator key made on
//! this machine through the node's [`Signer`] (EIP-2335 keystore, empty
//! signer state), its key code for a wallet, and the lookups of keys by
//! keyId, prefix or short code that `grant draft` shares.
//!
//! Nothing here prints or logs a secret: the password stays in its file,
//! and the secret key never leaves the signer.

use crate::cli::Parsed;
use crate::common::{self, Fail, Loaded, Res};
use node_api::hex::{h, h32, short_key};
use node_api::ports::{Signer, SignerError};
use node_api::types::KeyInfo;
use node_api::B32;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// A key's code for one account: its public key and its possession proof
/// for that account (P53 §5.1), as `ControlReply::KeyCode` carries it. A
/// grant drafted on another machine lists the key with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCode {
    /// The 48-byte public key, `0x` hex.
    pub pubkey: String,
    /// The possession proof, 96 bytes, `0x` hex.
    pub pop: String,
    /// The account it is for.
    pub account: String,
}

/// A key code checked: its key, its keyId and its proof.
#[derive(Clone, Debug)]
pub struct CheckedCode {
    /// The public key.
    pub pubkey: keys::bls::PublicKey,
    /// Its keyId.
    pub key_id: B32,
    /// The possession proof for `account`.
    pub pop: keys::bls::Signature,
    /// The account.
    pub account: keys::Address,
}

impl KeyCode {
    /// The code of `pubkey` with `pop` for `account`.
    pub fn new(pubkey: &keys::bls::PublicKey, pop: &keys::bls::Signature, account: &keys::Address) -> Self {
        KeyCode { pubkey: h(pubkey.as_bytes()), pop: h(pop.as_bytes()), account: account.to_string() }
    }

    /// Parses the code and checks its proof under `registry_domain`.
    ///
    /// # Errors
    ///
    /// A malformed key or proof, or a proof that does not verify.
    pub fn check(&self, registry_domain: &B32) -> Result<CheckedCode, String> {
        let pk_bytes = keys::hex::decode(self.pubkey.trim_start_matches("0x")).map_err(|e| format!("pubkey: {e}"))?;
        let pubkey = keys::bls::PublicKey::from_bytes(&pk_bytes).map_err(|e| format!("pubkey: {e}"))?;
        let pop_bytes = keys::hex::decode(self.pop.trim_start_matches("0x")).map_err(|e| format!("pop: {e}"))?;
        let pop = keys::bls::Signature::from_bytes(&pop_bytes).map_err(|e| format!("pop: {e}"))?;
        let account = keys::Address::parse(&self.account).map_err(|e| format!("account: {e}"))?;
        let key_id = pubkey.key_id();
        let digest = keys::digests::pop_digest(registry_domain, &key_id, &account);
        if !pubkey.verify_pop(&digest, &pop) {
            return Err("the possession proof does not verify for this account on this network".into());
        }
        Ok(CheckedCode { pubkey, key_id, pop, account })
    }
}

/// A signer error in plain words, with its exit code.
pub fn signer_fail(e: SignerError) -> Fail {
    match e {
        SignerError::NotYet(w) => Fail::not_yet(format!("the node's key store is not in this build yet ({w})")),
        SignerError::UnknownKey => Fail::usage("no such key on this machine"),
        SignerError::Locked => Fail::waiting("another process holds the key's lock; try again"),
        other => Fail::failed(other.to_string()),
    }
}

/// Checks the keystore password file before anything opens a keystore.
///
/// # Errors
///
/// Missing or empty.
pub fn check_password_file(l: &Loaded) -> Res<Vec<String>> {
    let pf = l.password_file();
    let text = std::fs::read(&pf).map_err(|e| {
        Fail::failed(format!(
            "the key's password file {} is missing ({e}). Run validator init{} again.",
            pf.display(),
            common::data_dir_flag(&l.data)
        ))
    })?;
    if text.iter().all(u8::is_ascii_whitespace) {
        return Err(Fail::failed(format!("the key's password file {} is empty", pf.display())));
    }
    let mut warnings = vec![];
    if common::readable_by_others(&pf) {
        warnings.push(format!("{} is readable by other users: chmod 600 it", pf.display()));
    }
    Ok(warnings)
}

/// The node's signer over the data directory's keys.
///
/// # Errors
///
/// The password file, or the signer refused to open.
pub fn open_signer(l: &Loaded) -> Res<(node::KeystoreSigner, Vec<String>)> {
    let warnings = check_password_file(l)?;
    let s = node::KeystoreSigner::open(&l.data, &l.config.config.keys, &l.network).map_err(signer_fail)?;
    Ok((s, warnings))
}

/// The key this machine holds that `query` names: its full keyId (with or
/// without `0x`), a unique prefix of at least four hex digits, its key code
/// (`9f3a2c71`, the end of its public key, as every screen shows it) or the
/// keyId's old short form (`9F3A.2C71`).
///
/// # Errors
///
/// No key, or more than one, matches.
pub fn find_key(keys: &[KeyInfo], query: &str) -> Res<KeyInfo> {
    let q = query.trim().to_ascii_lowercase();
    let bare = q.trim_start_matches("0x");
    let matches: Vec<&KeyInfo> = keys
        .iter()
        .filter(|k| {
            let id = k.key_id.to_ascii_lowercase();
            let id_bare = id.trim_start_matches("0x");
            let short =
                node_api::hex::parse32(&k.key_id).map(|b| short_key(&b).to_ascii_lowercase()).unwrap_or_default();
            let code = node_api::hex::key_code_hex(&k.pubkey).unwrap_or_default();
            id_bare == bare
                || short == q
                || (!code.is_empty() && code == bare)
                || (bare.len() >= 4 && bare.bytes().all(|c| c.is_ascii_hexdigit()) && id_bare.starts_with(bare))
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] if keys.is_empty() => {
            Err(Fail::usage(format!("no key matches {query:?}: this machine holds no key yet (validator keygen)")))
        }
        [] => Err(Fail::usage(format!(
            "no key matches {query:?}; this machine holds {}",
            keys.iter().map(display_name).collect::<Vec<_>>().join(", ")
        ))),
        _ => Err(Fail::usage(format!("{query:?} matches {} keys: give more of the keyId", matches.len()))),
    }
}

/// `9f3a2c71 "label"`: the key code (UI-SPEC A1) and the label.
pub fn display_name(k: &KeyInfo) -> String {
    let short = node_api::hex::key_code_hex(&k.pubkey).unwrap_or_else(|| {
        node_api::hex::parse32(&k.key_id).map(|b| short_key(&b)).unwrap_or_else(|_| k.key_id.clone())
    });
    match &k.label {
        Some(l) => format!("{short} \"{l}\""),
        None => short,
    }
}

/// The key code of `key` for `account`, made by the signer.
///
/// # Errors
///
/// The signer's.
pub fn key_code(signer: &dyn Signer, key: &KeyInfo, account: &keys::Address) -> Res<KeyCode> {
    let id = common::parse_b32(&key.key_id, "keyId")?;
    let pop = signer.pop(&id, account).map_err(signer_fail)?;
    let pk_bytes = keys::hex::decode(key.pubkey.trim_start_matches("0x")).map_err(Fail::failed)?;
    let pk = keys::bls::PublicKey::from_bytes(&pk_bytes).map_err(|e| Fail::failed(e.to_string()))?;
    Ok(KeyCode::new(&pk, &pop, account))
}

/// What keygen made or found.
#[derive(Debug)]
pub struct KeygenOut {
    /// The key.
    pub key: KeyInfo,
    /// Whether it was generated now.
    pub generated: bool,
    /// Its code, with `--account`.
    pub code: Option<KeyCode>,
}

/// keygen over any signer (the node's, or a test's).
///
/// # Errors
///
/// See the page.
pub fn keygen_with(signer: &dyn Signer, p: &Parsed, registry_domain: &B32) -> Res<KeygenOut> {
    let account = p.get("--account").map(common::parse_address).transpose()?;
    // 0.31.7, the family pack: without the running validator a
    // key, or a key's code (`--code`: its possession proof makes the key
    // serve that wallet's account), for an account this computer doesn't
    // sign for yet would add an account past the validator's check of the
    // most for one computer. A first key, or a key or code for a wallet a
    // key here was made for, only: another wallet of the same account too
    // is refused, as only the running validator knows an account's wallets.
    if let Some(a) = &account {
        let held = signer.keys().map_err(signer_fail)?;
        let made_for: Vec<&str> = held.iter().filter_map(|k| k.account.as_deref()).collect();
        if !made_for.is_empty() && !made_for.iter().any(|x| x.eq_ignore_ascii_case(&a.to_string())) {
            return Err(Fail::usage(format!(
                "{a} isn't a wallet this computer's keys were made for. With the validator stopped, keygen can't \
                 check which identity it belongs to. Start the validator, then run this command again."
            )));
        }
    }
    let (key, generated) = match p.get("--code") {
        Some(q) => {
            if account.is_none() {
                return Err(Fail::usage("--code needs --account: a key code is for one wallet"));
            }
            if p.get("--label").is_some() {
                return Err(Fail::usage("--label is for a new key; --code prints an existing key's code"));
            }
            (find_key(&signer.keys().map_err(signer_fail)?, q)?, false)
        }
        None => (signer.generate(p.get("--label")).map_err(signer_fail)?, true),
    };
    let code = match &account {
        Some(a) => {
            let c = key_code(signer, &key, a)?;
            c.check(registry_domain).map_err(|e| Fail::failed(format!("the signer's possession proof: {e}")))?;
            Some(c)
        }
        None => None,
    };
    Ok(KeygenOut { key, generated, code })
}

/// A new key made by the running node (`GenerateKey`), so it signs with it
/// at once: a key written to the key store behind the node's back was not
/// seen until a restart, and `grant draft --key` then failed with "not a
/// key of this node" (the stage-B CLI path). With `--account`, its code too.
fn keygen_by_node(api: &crate::api_client::Api, p: &Parsed) -> Res<KeygenOut> {
    use crate::api_client::{lost, COMMAND_WAIT};
    use node_api::status::{ControlCommand, ControlReply};
    let account = p.get("--account").map(common::parse_address).transpose()?;
    let ask = |c: ControlCommand| api.control(&c).map_err(|e| Fail::failed(e.to_string()));
    // A second GenerateKey makes a second key, so it is never sent again
    // (Api::control): after a lost answer the keys say whether one was made,
    // compared with the keys read before. Without that first read there is
    // nothing to compare, and a key held all along would read as new.
    let held = || -> Option<Vec<KeyInfo>> { api.keys().ok().map(|v| v.keys.into_iter().map(|k| k.key).collect()) };
    let before = held();
    // 0.31.7: with --account the node makes the key for that account, and
    // refuses a sixth account on this computer.
    let command = ControlCommand::GenerateKey {
        label: p.get("--label").map(str::to_string),
        account: account.map(|a| a.to_string()),
    };
    let key = match api.clone().with_timeout(COMMAND_WAIT).control(&command) {
        Ok(ControlReply::Key { key }) => key,
        Ok(other) => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        Err(e) if lost(&e) => {
            eprintln!("{}", crate::api_client::CHECKING);
            let new = |now: Vec<KeyInfo>, before: &[KeyInfo]| {
                now.into_iter().find(|k| !before.iter().any(|b| b.key_id == k.key_id))
            };
            let found = before.as_deref().and_then(|before| {
                (0..KEY_CHECK_TRIES).find_map(|i| {
                    if i > 0 {
                        std::thread::sleep(KEY_CHECK_EVERY);
                    }
                    held().and_then(|now| new(now, before))
                })
            });
            // Never "no key was made": that would send the holder to make a
            // second one while the first may still come.
            found.ok_or_else(|| {
                Fail::failed(format!(
                    "The validator's answer didn't arrive, so this command can't tell yet whether it made a key \
                     ({e}). Run validator status in a minute: it lists this computer's keys. Run validator keygen \
                     again only if no new key shows there."
                ))
            })?
        }
        Err(e) => return Err(Fail::failed(e.to_string())),
    };
    let code = match account {
        Some(a) => match ask(ControlCommand::KeyCode { key_id: key.key_id.clone(), account: a.to_string() })? {
            ControlReply::KeyCode { code } => {
                Some(serde_json::from_str::<KeyCode>(&code).map_err(|e| Fail::failed(format!("the key code: {e}")))?)
            }
            other => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        },
        None => None,
    };
    Ok(KeygenOut { key, generated: true, code })
}

/// After a lost answer to GenerateKey, how many times keygen reads the keys
/// again, and how far apart: the validator may still be making the key.
const KEY_CHECK_TRIES: u32 = 5;
const KEY_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

/// `validator keygen`.
pub fn run(p: &Parsed) -> Res<()> {
    let l = common::load(&common::data_dir(p), None)?;
    let by_node = match p.get("--code") {
        None => crate::grant::running_api(&l.data),
        Some(_) => None,
    };
    let (out, warnings) = match &by_node {
        Some(api) => (keygen_by_node(api, p)?, vec![]),
        None => {
            let (signer, warnings) = open_signer(&l)?;
            (keygen_with(&signer, p, &l.network.registry_domain)?, warnings)
        }
    };
    let id = common::parse_b32(&out.key.key_id, "keyId")?;
    let keystore = l.data.keystore(&id);
    if p.has("--json") {
        common::print_json(&json!({
            "key": out.key,
            "short": short_key(&id),
            "code": node_api::hex::key_code_hex(&out.key.pubkey),
            "generated": out.generated,
            "keystore": keystore,
            "key_code": out.code,
            "warnings": warnings,
        }));
        return Ok(());
    }
    for w in &warnings {
        eprintln!("Warning: {w}");
    }
    if !out.generated {
        // Only the code on stdout, so `> key-code.json` saves exactly it.
        let code = out.code.as_ref().ok_or_else(|| Fail::failed("no key code"))?;
        eprintln!("{}", join_code_lead(&format!("Join code of {} for", display_name(&out.key)), &code.account));
        println!("{}", join_code_line(code)?);
        return Ok(());
    }
    println!("Made validator key {}. It can't move NFTs or funds.", display_name(&out.key));
    if let Some(line) = held_line(by_node.is_some()) {
        println!("{line}");
    }
    println!("  keyId     {}", h32(&id));
    println!("  pubkey    {}", out.key.pubkey);
    println!(
        "  key file  {} (EIP-2335, encrypted with the password in {})",
        common::native_path(&keystore).display(),
        common::native_path(&l.password_file()).display()
    );
    println!();
    // The page's rule (UI-SPEC §5.2): a copy of a key, a restored backup
    // included, can sign a day twice, which excludes the account. A second
    // machine's key is no spare: each key signs only its own share (P53
    // §6.4; owner, B21).
    // One rule and what to do instead; the rest is Help's (fewer words,
    // docs/ui-words.md).
    println!("Keep this key on this computer only. A copy, from a backup or another computer, can sign a day");
    println!("twice, and then your account doesn't count for 30 days or more. If this computer is lost, make a");
    println!("new key on the new one and authorize it. The page explains keys under Keys › How keys work.");
    match &out.code {
        Some(code) => {
            println!("\n{}", join_code_lead("Join code for", &code.account));
            println!("{}", join_code_line(code)?);
            println!(
                "\nNext, if this is the account's first computer: validator grant draft{} --account {} --key {}",
                common::data_dir_flag(&l.data),
                code.account,
                node_api::hex::key_code_hex(&out.key.pubkey).unwrap_or_else(|| short_key(&id))
            );
        }
        None => {
            let dd = common::data_dir_flag(&l.data);
            let code = node_api::hex::key_code_hex(&out.key.pubkey).unwrap_or_else(|| short_key(&id));
            println!("\nNext, authorize it with your wallet:");
            println!("  validator grant sign-page{dd} --account <your wallet address>");
            println!(
                "  validator grant phone{dd} --account <your wallet address>   (with your phone, from a terminal)"
            );
            println!(
                "  validator grant draft{dd} --account <your wallet address> --key {code}   (then cast wallet sign)"
            );
        }
    }
    Ok(())
}

/// The words before a join code for `account`, after `first` ("Join code
/// for"): where it goes. The page takes it on a computer that already signs
/// for the account, under Keys › Add a computer in its Join code box
/// (grant.js parseKeyCode), and so does `grant draft` there, with that
/// computer's own key too: `--key-code` alone would draft the new key only
/// (resolve_keys), and the new authorization would drop the other. No
/// braces: the page reads from the first `{` to the last, so a paste of
/// these lines with the code works too.
fn join_code_lead(first: &str, account: &str) -> String {
    format!(
        "{first} {account}. On a computer that already signs for this account, paste it in Keys › Add a \
         computer, or\nsave it there as FILE and run `validator grant draft --account {account} --key YOUR_KEY_ID \
         --key-code FILE`:"
    )
}

/// The join code as keygen prints it: its JSON alone on one line, as in
/// node-ui's tools/joincode26.txt, the page's test sample.
fn join_code_line(code: &KeyCode) -> Res<String> {
    serde_json::to_string(code).map_err(|e| Fail::failed(e.to_string()))
}

/// What a running validator does with a key it made: it holds it, and it
/// signs once a wallet authorizes it, not before (round 6's Pi subject:
/// "The running validator made it and signs with it from now on", then
/// "Next: authorize it").
fn held_line(by_node: bool) -> Option<&'static str> {
    by_node.then_some("  The running validator holds it now, with no restart. It signs once your wallet authorizes it.")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::cli;
    use node_api::gate::SignableRoot;
    use protocol::messages::{CompareReport, CompareReportBody, CycleReport, CycleReportBody, Vote};
    use std::sync::Mutex;

    #[test]
    fn a_new_key_is_not_said_to_sign_before_it_is_authorized() {
        let line = held_line(true).unwrap();
        assert!(line.contains("signs once your wallet authorizes it"), "{line}");
        assert!(!line.contains("from now on") && !line.contains("made it"), "{line}");
        assert_eq!(held_line(false), None);
    }

    /// A signer with real BLS keys in memory, for the CLI's tests.
    #[derive(Debug, Default)]
    pub struct MemSigner {
        pub keys: Mutex<Vec<(KeyInfo, keys::bls::SecretKey)>>,
        pub registry_domain: B32,
    }

    impl MemSigner {
        pub fn new(registry_domain: B32) -> Self {
            MemSigner { keys: Mutex::new(vec![]), registry_domain }
        }

        pub fn with_key(registry_domain: B32, ikm: u8, label: Option<&str>) -> Self {
            let s = MemSigner::new(registry_domain);
            let sk = keys::bls::SecretKey::from_ikm(&[ikm; 32]).unwrap();
            let info = KeyInfo::of(&sk.public_key(), None, label, 0);
            s.keys.lock().unwrap().push((info, sk));
            s
        }
    }

    impl Signer for MemSigner {
        fn keys(&self) -> Result<Vec<KeyInfo>, SignerError> {
            Ok(self.keys.lock().unwrap().iter().map(|(k, _)| k.clone()).collect())
        }
        fn sign_vote(&self, _: &B32, _: &SignableRoot, _: &B32) -> Result<Vote, SignerError> {
            Err(SignerError::NotYet("test"))
        }
        fn sign_cycle_report(&self, _: &B32, _: u32, _: CycleReportBody) -> Result<CycleReport, SignerError> {
            Err(SignerError::NotYet("test"))
        }
        fn sign_compare_report(&self, _: &B32, _: u32, _: CompareReportBody) -> Result<CompareReport, SignerError> {
            Err(SignerError::NotYet("test"))
        }
        fn generate(&self, label: Option<&str>) -> Result<KeyInfo, SignerError> {
            let sk = keys::bls::SecretKey::generate().map_err(|e| SignerError::Keystore(e.to_string()))?;
            let info = KeyInfo::of(&sk.public_key(), None, label, 0);
            self.keys.lock().unwrap().push((info.clone(), sk));
            Ok(info)
        }
        fn pop(&self, key_id: &B32, account: &keys::Address) -> Result<keys::bls::Signature, SignerError> {
            let keys = self.keys.lock().unwrap();
            let (_, sk) = keys.iter().find(|(k, _)| k.key_id == h32(key_id)).ok_or(SignerError::UnknownKey)?;
            Ok(sk.sign_pop(&self.registry_domain, account))
        }
        fn last_signed(&self, _: &B32) -> Result<Option<u32>, SignerError> {
            Ok(None)
        }
        fn sign_peer_key(&self, _: &B32, _: &[u8]) -> Result<keys::bls::Signature, SignerError> {
            Err(SignerError::NotYet("test"))
        }
    }

    fn parsed(s: &str) -> Parsed {
        cli::parse(&cli::KEYGEN, &s.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap()
    }

    const ACCOUNT: &str = "0x1111111111111111111111111111111111111111";

    #[test]
    fn generates_and_makes_a_key_code_that_verifies() {
        let rd = node_api::NetworkParams::mainnet().registry_domain;
        let s = MemSigner::new(rd);
        let out = keygen_with(&s, &parsed(&format!("--label Pi --account {ACCOUNT}")), &rd).unwrap();
        assert!(out.generated);
        assert_eq!(out.key.label.as_deref(), Some("Pi"));
        let code = out.code.unwrap();
        let checked = code.check(&rd).unwrap();
        assert_eq!(h32(&checked.key_id), out.key.key_id);
        // The code does not verify on another network, or for another account.
        assert!(code.check(&node_api::NetworkParams::devnet("x").unwrap().registry_domain).is_err());
        let mut other = code.clone();
        other.account = "0x2222222222222222222222222222222222222222".into();
        assert!(other.check(&rd).is_err());
        // The JSON is exactly the three fields.
        let j: serde_json::Value = serde_json::to_value(&code).unwrap();
        assert_eq!(j.as_object().unwrap().len(), 3);
    }

    /// 0.31.7, the family pack: without the running validator,
    /// `keygen --account` makes a first key, or another key for an account a
    /// key here was made for, and refuses another account in plain words.
    #[test]
    fn without_the_validator_keygen_adds_no_other_account() {
        let rd = node_api::NetworkParams::mainnet().registry_domain;
        let s = MemSigner::new(rd);
        let sk = keys::bls::SecretKey::from_ikm(&[7; 32]).unwrap();
        let mine = common::parse_address(ACCOUNT).unwrap();
        s.keys.lock().unwrap().push((KeyInfo::of(&sk.public_key(), Some(&mine), None, 0), sk));
        let other = "0x2222222222222222222222222222222222222222";
        let e = keygen_with(&s, &parsed(&format!("--account {other}")), &rd).unwrap_err();
        assert_eq!(e.code, crate::cli::exit::USAGE);
        assert!(e.msg.contains("isn't a wallet this computer's keys were made for."), "{}", e.msg);
        assert!(e.msg.ends_with("Start the validator, then run this command again."), "{}", e.msg);
        assert_eq!(s.keys.lock().unwrap().len(), 1, "no key made");
        assert!(keygen_with(&s, &parsed(&format!("--account {ACCOUNT}")), &rd).is_ok(), "another key for its account");
        let fresh = MemSigner::new(rd);
        assert!(keygen_with(&fresh, &parsed(&format!("--account {other}")), &rd).is_ok(), "a first key");
        // A key made with no account, then its code for another wallet: its
        // possession proof would make it serve that account, so it's refused
        // too, and the key serves none yet.
        let k = keygen_with(&s, &parsed(""), &rd).unwrap().key;
        let e = keygen_with(&s, &parsed(&format!("--code {} --account {other}", k.key_id)), &rd).unwrap_err();
        assert!(e.msg.contains("isn't a wallet this computer's keys were made for."), "{}", e.msg);
        let held = s.keys().unwrap();
        assert_eq!(held.iter().find(|i| i.key_id == k.key_id).and_then(|i| i.account.clone()), None, "no proof made");
        // Its code for the account here is made.
        let out = keygen_with(&s, &parsed(&format!("--code {} --account {ACCOUNT}", k.key_id)), &rd).unwrap();
        assert!(out.code.is_some());
    }

    /// What `keygen --account` prints for a join code, word for word, is
    /// crates/node-ui/tools/joincode26.txt, which joincode26.test.mjs pastes
    /// into the page's Keys › Add a computer (grant.js parseKeyCode). Write
    /// the file again with JOINCODE_WRITE=1.
    #[test]
    fn the_join_code_is_the_one_the_page_takes() {
        let rd = node_api::NetworkParams::mainnet().registry_domain;
        let s = MemSigner::with_key(rd, 26, None);
        let k = s.keys().unwrap().remove(0);
        let out = keygen_with(&s, &parsed(&format!("--code {} --account {ACCOUNT}", k.key_id)), &rd).unwrap();
        let code = out.code.unwrap();
        let lead = join_code_lead("Join code for", &code.account);
        let printed = format!("{lead}\n{}\n", join_code_line(&code).unwrap());
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../node-ui/tools/joincode26.txt");
        if std::env::var_os("JOINCODE_WRITE").is_some() {
            std::fs::write(&file, &printed).unwrap();
        }
        let sample = std::fs::read_to_string(&file).unwrap().replace("\r\n", "\n");
        assert_eq!(sample, printed, "keygen prints another join code now: write {} again", file.display());
        // Where it goes, in two lines with no braces, then the code alone on
        // its line: the three fields of KeyCode, and a proof that checks.
        assert_eq!(lead.lines().count(), 2, "{lead}");
        assert!(lead.contains("On a computer that already signs for this account"), "{lead}");
        assert!(lead.contains("paste it in Keys › Add a computer"), "{lead}");
        assert!(!lead.contains(['{', '}']), "{lead}");
        // The command it names is a `grant draft` that keeps that computer's
        // own key (--key) beside the new one (--key-code): with --key-code
        // alone the new authorization would list the new key only.
        let cmd = lead.split('`').nth(1).unwrap();
        assert!(cmd.starts_with("validator grant draft "), "{cmd}");
        let args: Vec<String> = cmd.split_whitespace().skip(3).map(|a| a.replace("YOUR_KEY_ID", &k.key_id)).collect();
        let p = cli::parse(&cli::GRANT_DRAFT, &args).unwrap();
        assert_eq!(p.get("--account"), Some(ACCOUNT));
        assert_eq!(p.all("--key"), [k.key_id.as_str()]);
        assert_eq!(p.all("--key-code"), ["FILE"]);
        let line = sample.lines().last().unwrap();
        assert_eq!(line, join_code_line(&code).unwrap());
        let back: KeyCode = serde_json::from_str(line).unwrap();
        assert_eq!(back, code);
        back.check(&rd).unwrap();
    }

    #[test]
    fn the_code_of_an_existing_key_by_short_code_or_prefix() {
        let rd = [7u8; 32];
        let s = MemSigner::with_key(rd, 3, Some("A"));
        let k = s.keys().unwrap().remove(0);
        let id = node_api::hex::parse32(&k.key_id).unwrap();
        for q in
            [short_key(&id), k.key_id.clone(), k.key_id[2..10].to_string(), k.key_id.to_uppercase().replace("0X", "0x")]
        {
            let out = keygen_with(&s, &parsed(&format!("--code {q} --account {ACCOUNT}")), &rd).unwrap();
            assert!(!out.generated);
            assert_eq!(out.key.key_id, k.key_id, "{q}");
        }
        assert_eq!(keygen_with(&s, &parsed("--code 9F3A.2C71"), &rd).unwrap_err().code, cli::exit::USAGE);
        assert_eq!(
            keygen_with(&s, &parsed(&format!("--code ffff.ffff --account {ACCOUNT}")), &rd).unwrap_err().code,
            cli::exit::USAGE
        );
        assert_eq!(s.keys().unwrap().len(), 1, "nothing generated");
    }

    #[test]
    fn a_missing_signer_part_is_not_yet() {
        assert_eq!(signer_fail(SignerError::NotYet("x")).code, cli::exit::NOT_YET);
        assert_eq!(signer_fail(SignerError::Locked).code, cli::exit::WAITING);
        assert_eq!(signer_fail(SignerError::Keystore("wrong password".into())).code, cli::exit::FAILED);
    }

    #[test]
    fn find_key_refuses_ambiguity() {
        let mut a = KeyInfo::of(&keys::bls::SecretKey::from_ikm(&[1; 32]).unwrap().public_key(), None, None, 0);
        let mut b = a.clone();
        a.key_id = format!("0xabcd{}", "0".repeat(60));
        b.key_id = format!("0xabce{}", "0".repeat(60));
        let keys = vec![a.clone(), b];
        assert_eq!(find_key(&keys, "abc").unwrap_err().code, cli::exit::USAGE, "three digits is too short");
        assert_eq!(find_key(&keys, "abcd").unwrap().key_id, a.key_id);
        assert!(find_key(&[], "abcd").unwrap_err().msg.contains("keygen"));
    }

    /// `body` as a 200 answer.
    fn answer(body: &[u8]) -> Option<Vec<u8>> {
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        resp.extend_from_slice(body);
        Some(resp)
    }

    /// `GET /api/v1/keys` with no key, and with the fake node's keys.
    fn keys_views() -> (Vec<u8>, node_api::status::KeysView) {
        let none = node_api::status::KeysView { keys: vec![], grants: vec![], account_keys: vec![] };
        let made = node_api::StatusApi::keys(&node_ui::fake::FakeNode::new(node_ui::fake::Scenario::Final));
        assert!(!made.keys.is_empty(), "the fake node holds a key");
        (serde_json::to_vec(&none).unwrap(), made)
    }

    /// The stage-B CLI path: keygen while the node ran wrote a key the node
    /// never loaded. With a node running, keygen asks it for the key, after
    /// reading the keys it holds.
    #[test]
    fn keygen_asks_the_running_node_for_its_key() {
        use node_api::status::ControlReply;
        let key = KeyInfo {
            key_id: format!("0x{}", "ab".repeat(32)),
            pubkey: format!("0x{}", "cd".repeat(48)),
            account: None,
            label: Some("Pi".into()),
            created_unix: 5,
        };
        let (none, _) = keys_views();
        let body = serde_json::to_vec(&ControlReply::Key { key: key.clone() }).unwrap();
        let (url, rx) = crate::api_client::tests::serve_in_turn(vec![answer(&none), answer(&body)]);
        let api = crate::api_client::Api::new(&url, "tok").unwrap();
        let out = keygen_by_node(&api, &parsed("--label Pi")).unwrap();
        assert!(out.generated && out.code.is_none());
        assert_eq!(out.key, key);
        let asked: Vec<String> = rx.iter().take(2).collect();
        assert!(asked[0].starts_with("GET /api/v1/keys HTTP/1.1"), "{}", asked[0]);
        let req = &asked[1];
        assert!(req.starts_with("POST /api/v1/control HTTP/1.1"), "{req}");
        assert!(req.contains(r#""command":"generate_key""#) && req.contains(r#""label":"Pi""#), "{req}");
    }

    /// GenerateKey's answer didn't arrive: a second request would make a
    /// second key, so keygen reads the keys again. The key that wasn't
    /// there before is the one made; with none, it says so.
    #[test]
    fn keygen_reads_the_keys_after_an_answer_that_did_not_arrive() {
        let (none, made) = keys_views();
        let after = serde_json::to_vec(&made).unwrap();
        let (url, rx) = crate::api_client::tests::serve_in_turn(vec![answer(&none), None, answer(&after)]);
        let api = crate::api_client::Api::new(&url, "tok").unwrap();
        let out = keygen_by_node(&api, &parsed("--label Pi")).unwrap();
        assert_eq!(out.key, made.keys[0].key);
        let asked: Vec<String> = rx.iter().take(3).map(|r| r.lines().next().unwrap_or_default().to_string()).collect();
        assert_eq!(
            asked,
            ["GET /api/v1/keys HTTP/1.1", "POST /api/v1/control HTTP/1.1", "GET /api/v1/keys HTTP/1.1"],
            "GenerateKey once"
        );
    }

    /// The reviewer's case: under load the key made after a lost answer
    /// shows on the second read of the keys, not the first. keygen reads
    /// them a few times; it never says no key was made, which would lead to
    /// a second one.
    #[test]
    fn keygen_reads_the_keys_again_for_a_while_and_never_says_none_was_made() {
        let (none, made) = keys_views();
        let after = serde_json::to_vec(&made).unwrap();
        let (url, _rx) =
            crate::api_client::tests::serve_in_turn(vec![answer(&none), None, answer(&none), answer(&after)]);
        let api = crate::api_client::Api::new(&url, "tok").unwrap();
        assert_eq!(keygen_by_node(&api, &parsed("--label Pi")).unwrap().key, made.keys[0].key);
        // Still none after every read: it can't tell yet.
        let mut answers = vec![answer(&none), None];
        // One answer for each of the five reads (KEY_CHECK_TRIES).
        answers.extend(std::iter::repeat_n(answer(&none), 5));
        let (url, _rx) = crate::api_client::tests::serve_in_turn(answers);
        let api = crate::api_client::Api::new(&url, "tok").unwrap();
        let e = keygen_by_node(&api, &parsed("--label Pi")).unwrap_err();
        assert!(e.msg.starts_with("The validator's answer didn't arrive, so this command can't tell yet"), "{}", e.msg);
        assert!(!e.msg.contains("no key"), "{}", e.msg);
    }

    /// The reviewer's case: the keys couldn't be read before the press, so
    /// a key the validator held all along would read as the new one. With
    /// nothing to compare, keygen can't tell.
    #[test]
    fn keygen_with_no_first_read_of_the_keys_never_names_an_old_key_as_new() {
        let (_, held) = keys_views();
        let all_along = serde_json::to_vec(&held).unwrap();
        // The first read of the keys gets no answer, then the command none.
        let (url, _rx) = crate::api_client::tests::serve_in_turn(vec![None, None, answer(&all_along)]);
        let api = crate::api_client::Api::new(&url, "tok").unwrap();
        let e = keygen_by_node(&api, &parsed("--label Pi")).unwrap_err();
        assert!(e.msg.starts_with("The validator's answer didn't arrive, so this command can't tell yet"), "{}", e.msg);
    }
}
