//! [`KeystoreSigner`]: the node's keys in EIP-2335 keystores under
//! `<data>/keys/`, votes through `keys::signer::SignerState` under
//! `<data>/signer/` (P53 §5.6).
//!
//! ```text
//! keys/<keyId>.json            the key's public record (KeyInfo): pubkey, account, label, created
//! keys/<keyId>.keystore.json   its EIP-2335 keystore, under the password file's password
//! keys/<keyId>.secret          a plaintext secret (hex), only with keys.allow_plaintext
//! keys/session/<keyId>.keystore.json the session key's keystore: its Ed25519 seed and public key (key type 2)
//! signer/<keyId>.signer        the signer record (keys crate): the last cycle and digest signed
//! signer/<keyId>.<chain>.signer the record of a later chain (D168), such as 6529-validator-2
//! ```
//!
//! **One vote per key per cycle** (ARCHITECTURE.md §4.1). A vote is signed
//! only by `SignerState::sign_vote`, which takes the key's OS lock, writes
//! the record (cycle, digest) durably and only then signs; a second
//! different digest for a cycle is refused, a resend of the same digest is
//! allowed and, BLS being deterministic, byte-identical. The vote's digest
//! is computed by the keys crate from the [`SignableRoot`]'s fields.
//!
//! A key without a signer record does not sign (SIGNER_STATE): a key that
//! may have signed elsewhere needs its record imported; [`KeystoreSigner::generate`]
//! writes an empty one, because a fresh key cannot have signed.
//!
//! **The session key**: at most one Ed25519 key (key type 2), made once by
//! [`KeystoreSigner::make_session_key`]. Its signature over a transaction's
//! txId ([`KeystoreSigner::sign_session`]) is the chain's key type 2
//! signature. Its seed is kept in its own keystore under `keys/session/`,
//! under the password file's password, where the validator keys' scan
//! never meets it; the signer holds the key, not the seed. It is no
//! validator key: it signs no vote and no report.

use node_api::config::KeysSection;
use node_api::gate::SignableRoot;
use node_api::ports::{Signer, SignerError};
use node_api::types::{Address, KeyInfo};
use node_api::{DataDir, NetworkParams, B32};
use protocol::messages::{CompareReport, CompareReportBody, CycleReport, CycleReportBody, Report, Vote};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

use champion_keys::msgkey::MessageKey;
use keys::bls::SecretKey;
use keys::keystore::Keystore;
use keys::signer::{SignerError as StateError, SignerRecord, SignerState};

/// Protocol time for `created_unix`.
pub type Now = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Clone)]
struct Held {
    sk: SecretKey,
    info: KeyInfo,
}

/// The session key and its keyId (key type 2). The seed it was made from
/// is not kept; `MessageKey` zeroizes its own secret when dropped.
struct Session {
    key: MessageKey,
    key_id: B32,
}

impl Session {
    /// The session key of `seed`.
    fn of(seed: &[u8; 32]) -> Session {
        let key = MessageKey::from_seed(seed);
        let key_id = chain_tx::ids::key_id(2, &key.public());
        Session { key, key_id }
    }
}

/// The keys of one data directory.
pub struct KeystoreSigner {
    data: DataDir,
    network: NetworkParams,
    state: SignerState,
    password: Option<Zeroizing<String>>,
    keys: RwLock<BTreeMap<B32, Held>>,
    /// The session key, when one is held.
    session: RwLock<Option<Session>>,
    now: Now,
    /// Built by [`Self::in_memory`] (tests only, the `test-support`
    /// feature): the one kind
    /// [`Self::with_password`] takes.
    #[cfg(any(test, feature = "test-support"))]
    in_memory: bool,
}

impl std::fmt::Debug for KeystoreSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeystoreSigner")
            .field("data", &self.data)
            .field("chain_id", &self.network.chain_id)
            .field("keys", &self.read().keys().map(node_api::hex::short_key).collect::<Vec<_>>())
            .field("session", &self.session_key_id().as_ref().map(node_api::hex::short_key))
            .finish()
    }
}

fn io<E: std::fmt::Display>(e: E) -> SignerError {
    SignerError::Io(e.to_string())
}

fn state_error(e: StateError) -> SignerError {
    match e {
        StateError::Missing(p) => SignerError::StateMissing(format!("no signer record at {}", p.display())),
        StateError::Unreadable(m) => SignerError::StateMissing(m),
        StateError::Refused { recorded_cycle, requested_cycle } => SignerError::DoubleVote(format!(
            "cycle {requested_cycle} is at or below the recorded cycle {recorded_cycle} with another digest"
        )),
        StateError::Exists => SignerError::DoubleVote("the signer record is already at or above that cycle".into()),
        StateError::Io(m) => SignerError::Io(m),
        StateError::Stopped { seen_cycle } => SignerError::KeyElsewhere(seen_cycle),
    }
}

fn bare(b: &B32) -> String {
    keys::hex::encode(b)
}

/// Guard the allocation from the start, including a partial read on error.
fn read_secret_text(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    std::fs::File::open(path)?.read_to_string(&mut text)?;
    Ok(text)
}

impl KeystoreSigner {
    /// Opens the keys: reads the password file (when there is one),
    /// decrypts every keystore, opens the signer state for `network`.
    ///
    /// A data directory with no keys yet opens with none (setup is pending:
    /// `validator keygen`). A keystore without a password file is an error.
    ///
    /// # Errors
    ///
    /// [`SignerError::Keystore`] for a keystore that does not open, I/O.
    pub fn open(data: &DataDir, keys: &KeysSection, network: &NetworkParams) -> Result<Self, SignerError> {
        let pw_path = data.password(&keys.password_file);
        let password = match read_secret_text(&pw_path) {
            Ok(mut p) => {
                let len = p.trim_end_matches(['\r', '\n']).len();
                p.truncate(len);
                Some(p)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(e)),
        };
        let s = Self::bare(data, network, password)?;
        let dir = data.keys();
        let mut held = BTreeMap::new();
        if dir.is_dir() {
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .map_err(io)?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                let sk = if let Some(id) = name.strip_suffix(".keystore.json") {
                    let text = std::fs::read_to_string(dir.join(&name)).map_err(io)?;
                    let ks = Keystore::from_json(&text).map_err(|e| SignerError::Keystore(format!("{name}: {e}")))?;
                    let pw = s.password.as_deref().ok_or_else(|| {
                        SignerError::Keystore(format!("{name}: the password file {} is missing", pw_path.display()))
                    })?;
                    let sk = ks.decrypt_secret_key(pw).map_err(|e| SignerError::Keystore(format!("{name}: {e}")))?;
                    (id.to_string(), sk)
                } else if let Some(id) = name.strip_suffix(".secret") {
                    if !keys.allow_plaintext {
                        return Err(SignerError::Keystore(format!(
                            "{name}: a plaintext key, and keys.allow_plaintext is off"
                        )));
                    }
                    let text = read_secret_text(&dir.join(&name)).map_err(io)?;
                    let b = keys::hex::decode(text.trim())
                        .map(Zeroizing::new)
                        .map_err(|e| SignerError::Keystore(format!("{name}: {e}")))?;
                    let sk = SecretKey::from_bytes(&b).map_err(|e| SignerError::Keystore(format!("{name}: {e}")))?;
                    (id.to_string(), sk)
                } else {
                    continue;
                };
                let (id, sk) = sk;
                let key_id = sk.public_key().key_id();
                if bare(&key_id) != id {
                    return Err(SignerError::Keystore(format!("{name}: the file name is not the key's keyId")));
                }
                let info = s.read_record(&key_id).unwrap_or_else(|| KeyInfo::of(&sk.public_key(), None, None, 0));
                held.insert(key_id, Held { sk, info });
            }
        }
        *s.write() = held;
        s.open_session(&pw_path)?;
        s.begin_chain()?;
        Ok(s)
    }

    /// Opens the session key in `keys/session/`, when there is one: at
    /// most one keystore there, whose seed's public key is the one it
    /// stores and whose file name is that key's keyId; else open fails,
    /// naming the file, or the folder when it holds more than one.
    fn open_session(&self, pw_path: &Path) -> Result<(), SignerError> {
        let dir = self.session_dir();
        let names = self.session_keystores()?;
        let name = match names.as_slice() {
            [] => return Ok(()),
            [name] => name,
            _ => return Err(SignerError::Keystore(format!("{}: more than one session key", dir.display()))),
        };
        let path = dir.join(name);
        let refused = |why: String| SignerError::Keystore(format!("{}: {why}", path.display()));
        let pw = self.password.as_deref().ok_or_else(|| {
            SignerError::Keystore(format!("{}: the password file {} is missing", path.display(), pw_path.display()))
        })?;
        let text = std::fs::read_to_string(&path).map_err(|e| refused(e.to_string()))?;
        let ks = Keystore::from_json(&text).map_err(|e| refused(e.to_string()))?;
        let seed = ks.decrypt_seed(pw).map_err(|e| refused(e.to_string()))?;
        let session = Session::of(&seed);
        if ks.pubkey != session.key.public() {
            return Err(refused("the stored public key is not its seed's".into()));
        }
        if *name != format!("{}.keystore.json", bare(&session.key_id)) {
            return Err(refused("the file name is not the key's keyId".into()));
        }
        *self.session_write() = Some(session);
        Ok(())
    }

    /// `keys/session/`, the session key's folder.
    fn session_dir(&self) -> PathBuf {
        self.data.session_keys()
    }

    /// The keystores' names in `keys/session/`, the files that end in
    /// `.keystore.json`: none when the folder isn't there.
    fn session_keystores(&self) -> Result<Vec<String>, SignerError> {
        let dir = self.session_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let names: Vec<String> = std::fs::read_dir(&dir)
            .map_err(|e| io(format!("{}: {e}", dir.display())))?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".keystore.json"))
            .collect();
        Ok(names)
    }

    /// On a later chain (D168), each held key with a record on chain 1 and
    /// none here starts this chain's record at the day before its first
    /// signed day (`SignerState::begin_chain`): a key that signed chain 1's
    /// cycle N may sign this chain's cycle N. A key with no record on either
    /// chain stays without one, as on chain 1 (SIGNER_STATE until imported).
    fn begin_chain(&self) -> Result<(), SignerError> {
        if self.network.signer_tag().is_none() {
            return Ok(());
        }
        let chain_1 = SignerState::open(self.data.signer(), [0u8; 32]).map_err(state_error)?;
        let last_unsignable = self.network.first_signed_day.saturating_sub(1);
        for key_id in self.read().keys() {
            if self.state.begin_chain(key_id, &chain_1, last_unsignable).map_err(state_error)? {
                tracing::info!(
                    key = %node_api::hex::short_key(key_id),
                    chain = %self.network.chain_id,
                    "the key's record on {} starts at cycle {last_unsignable}, from its record on chain 1",
                    self.network.chain_id
                );
            }
        }
        Ok(())
    }

    fn bare(data: &DataDir, network: &NetworkParams, password: Option<Zeroizing<String>>) -> Result<Self, SignerError> {
        std::fs::create_dir_all(data.signer()).map_err(io)?;
        let state = match network.signer_tag() {
            None => SignerState::open(data.signer(), network.network_id),
            Some(tag) => SignerState::open_tagged(data.signer(), network.network_id, tag),
        }
        .map_err(state_error)?;
        Ok(KeystoreSigner {
            data: data.clone(),
            network: network.clone(),
            state,
            password,
            keys: RwLock::new(BTreeMap::new()),
            session: RwLock::new(None),
            now: Arc::new(system_now),
            #[cfg(any(test, feature = "test-support"))]
            in_memory: false,
        })
    }

    /// Keys held in memory, without keystores: for simulations and tests
    /// (only with the `test-support` feature, which node's own tests turn
    /// on; no release builds it).
    /// Each key without a signer record gets an empty one at cycle 0 (it
    /// has never signed); the signer state is on disk as always.
    ///
    /// # Errors
    ///
    /// I/O.
    #[cfg(any(test, feature = "test-support"))]
    pub fn in_memory(data: &DataDir, network: &NetworkParams, secrets: Vec<SecretKey>) -> Result<Self, SignerError> {
        let mut s = Self::bare(data, network, None)?;
        s.in_memory = true;
        {
            let mut keys = s.write();
            for sk in secrets {
                let info = KeyInfo::of(&sk.public_key(), None, None, 0);
                keys.insert(sk.public_key().key_id(), Held { sk, info });
            }
        }
        // A later chain starts from chain 1's records first, as on disk.
        s.begin_chain()?;
        let ids: Vec<B32> = s.read().keys().copied().collect();
        for key_id in ids {
            match s.state.load(&key_id) {
                Ok(_) => {}
                Err(StateError::Missing(_)) => s.state.create_empty(&key_id, 0).map_err(state_error)?,
                Err(e) => return Err(state_error(e)),
            }
        }
        Ok(s)
    }

    /// Tests only: an in-memory signer ([`Self::in_memory`]) that makes new
    /// keys (`Signer::generate`) with `password` for their keystores, as an
    /// installed node does with `validator init`'s password (the sim's
    /// family test makes keys for other accounts). Nothing an installed
    /// node runs reaches it: the node and the CLI open their keystores with
    /// [`Self::open`], whose password comes from the config's password
    /// file, and only tests build in-memory signers. Any other signer
    /// refuses, before anything is written.
    ///
    /// # Errors
    ///
    /// A signer that isn't in memory; the keys folder in the test's data
    /// directory can't be made.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_password(mut self, password: String) -> Result<Self, SignerError> {
        let password = Zeroizing::new(password);
        if !self.in_memory {
            return Err(SignerError::Keystore("only an in-memory test signer takes a password here".into()));
        }
        std::fs::create_dir_all(self.data.keys()).map_err(io)?;
        self.password = Some(password);
        Ok(self)
    }

    /// Tests only: holds the session key of `seed`, written nowhere, as
    /// [`Self::open`] holds the one it reads from its keystore.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_session_seed(self, seed: &[u8; 32]) -> Self {
        *self.session_write() = Some(Session::of(seed));
        self
    }

    /// Uses `now` for `created_unix` (protocol time: a devnet's clock).
    pub fn with_now(mut self, now: Now) -> Self {
        self.now = now;
        self
    }

    /// The data directory.
    pub fn data(&self) -> &DataDir {
        &self.data
    }

    /// The network whose NETWORK_ID votes bind.
    pub fn network(&self) -> &NetworkParams {
        &self.network
    }

    /// The signer record of a key, as the keys crate keeps it.
    ///
    /// # Errors
    ///
    /// SIGNER_STATE when it is missing or unreadable.
    pub fn record(&self, key_id: &B32) -> Result<SignerRecord, SignerError> {
        self.state.load(key_id).map_err(state_error)
    }

    /// Imports a signer record from another machine (moving a key): it may
    /// only raise the recorded cycle.
    ///
    /// # Errors
    ///
    /// A record below the one held, I/O.
    pub fn import_record(&self, record: &SignerRecord) -> Result<(), SignerError> {
        self.state.import(record).map_err(state_error)
    }

    /// Writes an empty signer record for a key whose history is unknown:
    /// it signs nothing up to and including `last_unsignable` (ARCHITECTURE.md
    /// §4.2: a fresh install of an existing key waits for the next cycle).
    ///
    /// # Errors
    ///
    /// A record already exists, I/O.
    pub fn start_record(&self, key_id: &B32, last_unsignable: u32) -> Result<(), SignerError> {
        self.state.create_empty(key_id, last_unsignable).map_err(state_error)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<B32, Held>> {
        self.keys.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<B32, Held>> {
        self.keys.write().unwrap_or_else(|p| p.into_inner())
    }

    fn session_read(&self) -> std::sync::RwLockReadGuard<'_, Option<Session>> {
        self.session.read().unwrap_or_else(|p| p.into_inner())
    }

    fn session_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<Session>> {
        self.session.write().unwrap_or_else(|p| p.into_inner())
    }

    fn held(&self, key_id: &B32) -> Result<Held, SignerError> {
        self.read().get(key_id).cloned().ok_or(SignerError::UnknownKey)
    }

    /// A devnet's champion signing service's holder record for validator
    /// key `key_id`: its statement that the service's message and
    /// encryption keys act for it on network `network_id`
    /// ([`keys::bls::SecretKey::sign_champion_holder`]). It verifies as
    /// nothing else: no vote, report or peer key.
    pub fn sign_champion_holder(
        &self,
        key_id: &B32,
        network_id: &B32,
        message_key: &B32,
        enc_key: &B32,
    ) -> Result<keys::bls::Signature, SignerError> {
        Ok(self.held(key_id)?.sk.sign_champion_holder(network_id, message_key, enc_key))
    }

    /// Validator key `key_id`'s endorsement of a CHAMPION_LIST record on
    /// network `network_id`: its signature over the record's `listDigest`,
    /// which the keys crate builds from `list`'s fields
    /// ([`keys::bls::SecretKey::sign_champion_list`]). It verifies as
    /// nothing else: no vote, report, peer key or holder record.
    pub fn sign_champion_list(
        &self,
        key_id: &B32,
        network_id: &B32,
        list: &keys::digests::ChampionList<'_>,
    ) -> Result<keys::bls::Signature, SignerError> {
        Ok(self.held(key_id)?.sk.sign_champion_list(network_id, list))
    }

    /// The session key's public key, when one is held.
    pub fn session_key(&self) -> Option<[u8; 32]> {
        self.session_read().as_ref().map(|s| s.key.public())
    }

    /// The session key's keyId (key type 2), when one is held.
    pub fn session_key_id(&self) -> Option<B32> {
        self.session_read().as_ref().map(|s| s.key_id)
    }

    /// Makes the session key from OS randomness and writes its keystore
    /// into `keys/session/`, under the password file's password; returns
    /// its public key. Once only, before anything is written: a signer that
    /// holds one refuses, and so does one whose `keys/session/` holds a
    /// keystore already, written since it opened; a restart opens that one.
    ///
    /// # Errors
    ///
    /// A session key is held, or `keys/session/` holds a keystore; no
    /// password file; I/O.
    pub fn make_session_key(&self) -> Result<[u8; 32], SignerError> {
        let mut slot = self.session_write();
        if slot.is_some() {
            return Err(SignerError::Keystore("a session key is held already".into()));
        }
        if !self.session_keystores()?.is_empty() {
            return Err(SignerError::Keystore(format!(
                "{}: a session keystore is there already; restart to open it",
                self.session_dir().display()
            )));
        }
        let password = self.password.as_deref().ok_or_else(|| {
            SignerError::Keystore("no keystore password file: run `validator init` first".to_string())
        })?;
        let seed = keys::keystore::new_seed().map_err(io)?;
        let session = Session::of(&seed);
        let public = session.key.public();
        let ks = Keystore::encrypt_seed(&seed, &public, password).map_err(|e| SignerError::Keystore(e.to_string()))?;
        write_new(&self.session_dir(), &format!("{}.keystore.json", bare(&session.key_id)), ks.to_json().as_bytes())?;
        *slot = Some(session);
        Ok(public)
    }

    /// The session key's signature over `tx_id`: a transaction's key type 2
    /// signature, which the chain checks with `chain_tx::sig::verify_ed25519`.
    ///
    /// # Errors
    ///
    /// [`SignerError::UnknownKey`] when no session key is held.
    pub fn sign_session(&self, tx_id: &B32) -> Result<[u8; 64], SignerError> {
        self.session_read().as_ref().map(|s| s.key.sign(tx_id)).ok_or(SignerError::UnknownKey)
    }

    /// The keys held now, each with its secret, for the chain's signers
    /// (`chain_engine::keys`), which sign under their own records and
    /// tags. The daily path reads nothing of it.
    pub(crate) fn chain_secrets(&self) -> Vec<(B32, SecretKey)> {
        self.read().iter().map(|(id, h)| (*id, h.sk.clone())).collect()
    }

    /// This folder's daily signer state, for the chain signer's resume,
    /// which raises the chain record before the daily one.
    pub(crate) fn daily_state(&self) -> &SignerState {
        &self.state
    }

    fn read_record(&self, key_id: &B32) -> Option<KeyInfo> {
        let text = std::fs::read_to_string(self.data.key_record(key_id)).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn write_record(&self, info: &KeyInfo) -> Result<(), SignerError> {
        let json = serde_json::to_vec_pretty(info).map_err(io)?;
        let key_id = node_api::hex::parse32(&info.key_id).map_err(io)?;
        let path = self.data.key_record(&key_id);
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        crate::store::write_private_durably(&self.data.keys(), &name, &json).map_err(io)
    }
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), SignerError> {
    if dir.join(name).exists() {
        return Err(SignerError::Io(format!("{} exists", dir.join(name).display())));
    }
    crate::store::write_private_durably(dir, name, bytes).map_err(io)
}

impl Signer for KeystoreSigner {
    fn keys(&self) -> Result<Vec<KeyInfo>, SignerError> {
        Ok(self.read().values().map(|h| h.info.clone()).collect())
    }

    fn sign_vote(&self, key_id: &B32, root: &SignableRoot, grant_hash: &B32) -> Result<Vote, SignerError> {
        if root.network_id() != &self.network.network_id {
            return Err(SignerError::Io("the root binds another network's NETWORK_ID".into()));
        }
        // D168: a chain signs only its own days.
        if !self.network.counts_day(root.cycle_day()) {
            return Err(SignerError::Io(format!(
                "cycle {} is not a day of {}, which signs from cycle {}{}",
                root.cycle_day(),
                self.network.chain_id,
                self.network.first_signed_day,
                self.network.next_chain_from.map(|d| format!(" to cycle {}", d - 1)).unwrap_or_default()
            )));
        }
        let h = self.held(key_id)?;
        let signature =
            self.state.sign_vote(&h.sk, root.cycle_day(), root.root(), root.source_class()).map_err(state_error)?;
        Ok(Vote {
            cycle_day: root.cycle_day(),
            cycle_root: *root.root(),
            source_class: root.source_class(),
            key_id: *key_id,
            grant_hash: *grant_hash,
            signature,
        })
    }

    fn sign_cycle_report(&self, key_id: &B32, day: u32, body: CycleReportBody) -> Result<CycleReport, SignerError> {
        let h = self.held(key_id)?;
        Report::sign(day, body, &h.sk, &self.network.network_id).map_err(io)
    }

    fn sign_compare_report(
        &self,
        key_id: &B32,
        day: u32,
        body: CompareReportBody,
    ) -> Result<CompareReport, SignerError> {
        let h = self.held(key_id)?;
        Report::sign(day, body, &h.sk, &self.network.network_id).map_err(io)
    }

    fn generate(&self, label: Option<&str>) -> Result<KeyInfo, SignerError> {
        let password = self.password.as_deref().ok_or_else(|| {
            SignerError::Keystore("no keystore password file: run `validator init` first".to_string())
        })?;
        let sk = SecretKey::generate().map_err(io)?;
        let key_id = sk.public_key().key_id();
        let ks = Keystore::encrypt_secret_key(&sk, password).map_err(|e| SignerError::Keystore(e.to_string()))?;
        let info = KeyInfo::of(&sk.public_key(), None, label, (self.now)());
        // The signer record first: a key with a keystore and no record would
        // refuse to sign; a record without a keystore is harmless.
        self.state.create_empty(&key_id, 0).map_err(state_error)?;
        write_new(&self.data.keys(), &format!("{}.keystore.json", bare(&key_id)), ks.to_json().as_bytes())?;
        self.write_record(&info)?;
        self.write().insert(key_id, Held { sk, info: info.clone() });
        Ok(info)
    }

    fn pop(&self, key_id: &B32, account: &Address) -> Result<keys::bls::Signature, SignerError> {
        let mut h = self.held(key_id)?;
        let pop = h.sk.sign_pop(&self.network.registry_domain, account);
        let account_s = account.to_string();
        if h.info.account.as_deref() != Some(account_s.as_str()) {
            h.info.account = Some(account_s);
            // Recorded for the operator; the key works without it.
            if self.data.keys().is_dir() {
                self.write_record(&h.info)?;
            }
            self.write().insert(*key_id, h);
        }
        Ok(pop)
    }

    fn last_signed(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let rec = self.state.load(key_id).map_err(state_error)?;
        Ok(rec.digest.map(|_| rec.cycle))
    }

    fn record(&self, key_id: &B32) -> Result<(u32, Option<B32>), SignerError> {
        let rec = self.state.load(key_id).map_err(state_error)?;
        Ok((rec.cycle, rec.digest))
    }

    fn stop_key(&self, key_id: &B32, seen_cycle: u32) -> Result<(), SignerError> {
        self.held(key_id)?;
        self.state.stop(key_id, seen_cycle).map_err(state_error)
    }

    fn key_stopped(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        match self.state.stopped(key_id) {
            Ok(s) => Ok(s),
            // A damaged stop file stops the key all the same.
            Err(StateError::Unreadable(_)) => Ok(Some(0)),
            Err(e) => Err(state_error(e)),
        }
    }

    fn settle_stop(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        self.state.settle_stop(key_id).map_err(state_error)
    }

    fn stop_state(&self, key_id: &B32) -> Result<Option<keys::signer::StopState>, SignerError> {
        self.state.stop_state(key_id).map_err(state_error)
    }

    fn resume_key(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        self.held(key_id)?;
        self.state.resume(key_id).map_err(state_error)
    }

    fn sign_peer_key(&self, key_id: &B32, peer_id: &[u8]) -> Result<keys::bls::Signature, SignerError> {
        let h = self.held(key_id)?;
        Ok(h.sk.sign_peer_key(&self.network.network_id, peer_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::digests::SourceClass;
    use node_api::types::{DualRunReport, SourceEvidence};
    use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
    use protocol::messages::DualRun;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp(tag: &str) -> DataDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "node-signer-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        DataDir::new(d)
    }

    #[cfg(unix)]
    #[test]
    fn new_signer_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let d = temp("modes");
        for dir in [d.keys(), d.keys().join("session")] {
            write_new(&dir, "sample", b"fixture").unwrap();
            let file = std::fs::metadata(dir.join("sample")).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(d.root()).unwrap();
    }

    pub(crate) fn root(net: &NetworkParams, day: u32, salt: u8) -> SignableRoot {
        let header = node_api::types::CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: 100,
            cutoff_hash: [2; 32],
            cutoff_timestamp: u64::from(day) * 86_400 - 1,
            wallet_root: [salt; 32],
            wallet_count: 1,
            identity_count: 1,
            total_tdh: 10,
            token_root: [4; 32],
            token_count: 1,
        };
        let dual = DualRunReport {
            implementations: RUST_CORE | PROGRAM_B,
            outcome: DualRun::Agreed,
            differences: vec![],
            millis: [0; 3],
        };
        let source = SourceEvidence {
            class: SourceClass::Verified,
            source_text: "replay".into(),
            anchor_number: 0,
            anchor_hash: [0; 32],
            servers: vec![],
        };
        SignableRoot::devnet_replay(&header, &source, &dual, net).unwrap()
    }

    /// D156: a key's statement that it runs on this machine binds the
    /// machine's peer ID and the signer's network, and needs no signer
    /// record (it is no vote).
    #[test]
    fn a_key_names_the_machine_it_runs_on() {
        let d = temp("peer-key");
        let net = NetworkParams::devnet("signer").unwrap();
        let sk = SecretKey::from_ikm(&[4; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let s = KeystoreSigner::in_memory(&d, &net, vec![sk.clone()]).unwrap();
        let sig = s.sign_peer_key(&kid, b"12D3KooWExamplePeer").unwrap();
        assert!(sk.public_key().verify_peer_key(&net.network_id, b"12D3KooWExamplePeer", &sig));
        assert!(!sk.public_key().verify_peer_key(&net.network_id, b"12D3KooWAnotherPeer", &sig));
        assert_eq!(s.last_signed(&kid).unwrap(), None, "no vote recorded");
        assert!(matches!(s.sign_peer_key(&[9; 32], b"12D3KooWExamplePeer"), Err(SignerError::UnknownKey)));
    }

    #[test]
    fn in_memory_keys_sign_once_per_cycle_and_resend_identically() {
        let d = temp("mem");
        let net = NetworkParams::devnet("signer").unwrap();
        let sk = SecretKey::from_ikm(&[3; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let s = KeystoreSigner::in_memory(&d, &net, vec![sk.clone()]).unwrap();
        assert_eq!(s.keys().unwrap().len(), 1);
        assert_eq!(s.last_signed(&kid).unwrap(), None);
        let a = s.sign_vote(&kid, &root(&net, 10, 1), &[5; 32]).unwrap();
        assert!(sk.public_key().verify(&a.digest(&net.network_id), &a.signature));
        assert_eq!(s.last_signed(&kid).unwrap(), Some(10));
        // A resend is byte-identical; another root is a double vote.
        assert_eq!(s.sign_vote(&kid, &root(&net, 10, 1), &[5; 32]).unwrap(), a);
        assert!(matches!(s.sign_vote(&kid, &root(&net, 10, 2), &[5; 32]), Err(SignerError::DoubleVote(_))));
        // Reopened over the same directory: the record holds.
        drop(s);
        let s = KeystoreSigner::in_memory(&d, &net, vec![sk]).unwrap();
        assert!(matches!(s.sign_vote(&kid, &root(&net, 10, 2), &[5; 32]), Err(SignerError::DoubleVote(_))));
        assert_eq!(s.sign_vote(&kid, &root(&net, 10, 1), &[5; 32]).unwrap(), a);
        assert!(matches!(s.sign_vote(&[9; 32], &root(&net, 11, 1), &[5; 32]), Err(SignerError::UnknownKey)));
        // A root of another network is refused before the signer state.
        let other = NetworkParams::devnet("other").unwrap();
        assert!(matches!(s.sign_vote(&kid, &root(&other, 11, 1), &[5; 32]), Err(SignerError::Io(_))));
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn a_key_without_its_record_does_not_sign() {
        let d = temp("missing");
        let net = NetworkParams::devnet("signer").unwrap();
        let sk = SecretKey::from_ikm(&[4; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let s = KeystoreSigner::in_memory(&d, &net, vec![sk.clone()]).unwrap();
        std::fs::remove_file(s.state.path_for(&kid)).unwrap();
        assert!(matches!(s.sign_vote(&kid, &root(&net, 10, 1), &[5; 32]), Err(SignerError::StateMissing(_))));
        assert!(matches!(s.last_signed(&kid), Err(SignerError::StateMissing(_))));
        // The operator starts it at a cycle: nothing up to it signs.
        s.start_record(&kid, 10).unwrap();
        assert!(matches!(s.sign_vote(&kid, &root(&net, 10, 1), &[5; 32]), Err(SignerError::DoubleVote(_))));
        s.sign_vote(&kid, &root(&net, 11, 1), &[5; 32]).unwrap();
        let _ = std::fs::remove_dir_all(d.root());
    }

    /// 0.31.7: only an in-memory test signer takes a password this way; one
    /// opened over a data directory refuses, and writes nothing.
    #[test]
    fn only_an_in_memory_signer_takes_a_password() {
        let d = temp("password");
        let net = NetworkParams::devnet("signer").unwrap();
        let opened = KeystoreSigner::open(&d, &KeysSection::default(), &net).unwrap();
        assert!(matches!(opened.with_password("x".into()), Err(SignerError::Keystore(_))));
        assert!(!d.keys().exists(), "nothing written");
        let mem = KeystoreSigner::in_memory(&d, &net, vec![]).unwrap();
        assert!(matches!(mem.generate(None), Err(SignerError::Keystore(_))), "no password: no key");
        let mem = KeystoreSigner::in_memory(&d, &net, vec![]).unwrap().with_password("x".into()).unwrap();
        let made = mem.generate(None).unwrap();
        assert_eq!(mem.keys().unwrap().len(), 1, "{made:?}");
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn generated_keys_are_kept_in_keystores_and_reopen() {
        let d = temp("keystore");
        let net = NetworkParams::devnet("signer").unwrap();
        let keys_cfg = KeysSection::default();
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap();
        assert!(s.keys().unwrap().is_empty(), "no keys yet: setup pending");
        assert!(matches!(s.generate(None), Err(SignerError::Keystore(_))), "no password file");
        let pw = d.password(&keys_cfg.password_file);
        std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
        std::fs::write(&pw, "correct horse\n").unwrap();
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap().with_now(Arc::new(|| 1_234));
        let info = s.generate(Some("Closet Pi")).unwrap();
        assert_eq!(info.label.as_deref(), Some("Closet Pi"));
        assert_eq!(info.created_unix, 1_234);
        let kid = node_api::hex::parse32(&info.key_id).unwrap();
        let account = Address([0x42; 20]);
        let pop = s.pop(&kid, &account).unwrap();
        let pk = keys::bls::PublicKey::from_bytes(&keys::hex::decode(&info.pubkey).unwrap()).unwrap();
        assert!(pk.verify_pop(&keys::digests::pop_digest(&net.registry_domain, &kid, &account), &pop));
        let v = s.sign_vote(&kid, &root(&net, 20, 1), &[1; 32]).unwrap();
        drop(s);
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap();
        let back = s.keys().unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].label.as_deref(), Some("Closet Pi"));
        assert_eq!(back[0].account.as_deref(), Some(account.to_string().as_str()));
        assert_eq!(s.sign_vote(&kid, &root(&net, 20, 1), &[1; 32]).unwrap(), v);
        // A wrong password fails loudly.
        std::fs::write(&pw, "wrong").unwrap();
        assert!(matches!(KeystoreSigner::open(&d, &keys_cfg, &net), Err(SignerError::Keystore(_))));
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn password_buffer_preserves_spaces_and_trims_only_line_endings() {
        let d = temp("password-lines");
        let net = NetworkParams::devnet("signer").unwrap();
        let cfg = KeysSection::default();
        let path = d.password(&cfg.password_file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (input, expected) in [(" sample \r\n\n", " sample "), ("\r\n", ""), ("sample", "sample")] {
            std::fs::write(&path, input).unwrap();
            let s = KeystoreSigner::open(&d, &cfg, &net).unwrap();
            let stored: &Zeroizing<String> = s.password.as_ref().unwrap();
            assert!(stored.as_str() == expected);
        }
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn valid_plaintext_key_opens_only_when_enabled() {
        let d = temp("plain-enabled");
        let net = NetworkParams::devnet("signer").unwrap();
        let bytes = [0x0a; keys::bls::SECRET_LEN];
        let kid = SecretKey::from_bytes(&bytes).unwrap().public_key().key_id();
        std::fs::create_dir_all(d.keys()).unwrap();
        let text = format!(" 0x{}\r\n", keys::hex::encode(&bytes).to_ascii_uppercase());
        std::fs::write(d.keys().join(format!("{}.secret", bare(&kid))), text).unwrap();
        let mut cfg = KeysSection { allow_plaintext: false, ..KeysSection::default() };
        assert!(matches!(KeystoreSigner::open(&d, &cfg, &net), Err(SignerError::Keystore(_))));
        cfg.allow_plaintext = true;
        let s = KeystoreSigner::open(&d, &cfg, &net).unwrap();
        let keys = s.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(node_api::hex::parse32(&keys[0].key_id).unwrap(), kid);
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn plaintext_keys_need_the_setting() {
        let d = temp("plain");
        let net = NetworkParams::devnet("signer").unwrap();
        let sk = SecretKey::from_ikm(&[6; 32]).unwrap();
        let kid = sk.public_key().key_id();
        std::fs::create_dir_all(d.keys()).unwrap();
        // Not a scalar: the file is refused either way, for different reasons.
        std::fs::write(d.keys().join(format!("{}.secret", bare(&kid))), "00").unwrap();
        let cfg = KeysSection { allow_plaintext: false, ..KeysSection::default() };
        assert!(matches!(KeystoreSigner::open(&d, &cfg, &net), Err(SignerError::Keystore(_))));
        let cfg = KeysSection { allow_plaintext: true, ..KeysSection::default() };
        assert!(matches!(KeystoreSigner::open(&d, &cfg, &net), Err(SignerError::Keystore(_))), "zero is no key");
        let _ = std::fs::remove_dir_all(d.root());
    }

    #[test]
    fn reports_are_signed_by_the_key() {
        let d = temp("reports");
        let net = NetworkParams::devnet("signer").unwrap();
        let sk = SecretKey::from_ikm(&[7; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let s = KeystoreSigner::in_memory(&d, &net, vec![sk.clone()]).unwrap();
        let body = crate::reports::tests::not_signed_body();
        let r = s.sign_cycle_report(&kid, 5, body).unwrap();
        assert!(r.verify(&sk.public_key(), &net.network_id));
        let _ = std::fs::remove_dir_all(d.root());
    }

    /// The session key: made once, into `keys/session/`; its signature over
    /// a txId passes the chain's key type 2 check; after a reopen it is
    /// held again, beside every validator key. Must-fail: its keystore in
    /// `keys/`, where the validator keys' scan meets it.
    #[test]
    fn a_session_key_made_reads_back_after_a_reopen() {
        let d = temp("session");
        let net = NetworkParams::devnet("signer").unwrap();
        let keys_cfg = KeysSection::default();
        let pw = d.password(&keys_cfg.password_file);
        std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
        std::fs::write(&pw, "correct horse\n").unwrap();
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap();
        assert_eq!(s.session_key(), None, "none until made");
        let bls = s.generate(None).unwrap();
        let public = s.make_session_key().unwrap();
        let key_id = chain_tx::ids::key_id(2, &public);
        assert_eq!(s.session_key_id(), Some(key_id));
        assert!(matches!(s.make_session_key(), Err(SignerError::Keystore(_))), "made once");
        let sig = s.sign_session(&[5; 32]).unwrap();
        assert!(chain_tx::sig::verify_ed25519(&public, &[5; 32], &sig).is_ok(), "the chain's check");
        assert!(chain_tx::sig::verify_ed25519(&public, &[6; 32], &sig).is_err(), "over its txId alone");
        drop(s);
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap();
        assert_eq!((s.session_key(), s.session_key_id()), (Some(public), Some(key_id)), "held again");
        assert_eq!(s.keys().unwrap(), vec![bls], "every validator key");
        assert_eq!(s.sign_session(&[5; 32]).unwrap(), sig, "the same key");
        let file = d.keys().join("session").join(format!("{}.keystore.json", bare(&key_id)));
        assert!(file.is_file(), "its own folder");
        let _ = std::fs::remove_dir_all(d.root());
    }

    /// A session keystore opens only when its seed's public key is the one
    /// it stores and its file name is that key's keyId, and only alone in
    /// its folder; else open fails, naming the file. A test's signer holds
    /// a seed's key as open does.
    #[test]
    fn a_session_keystore_whose_key_isnt_its_seeds_doesnt_open() {
        let d = temp("session-key");
        let net = NetworkParams::devnet("signer").unwrap();
        let keys_cfg = KeysSection::default();
        let pw = d.password(&keys_cfg.password_file);
        std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
        std::fs::write(&pw, "pw\n").unwrap();
        let dir = d.keys().join("session");
        std::fs::create_dir_all(&dir).unwrap();
        let name = |public: &[u8; 32]| format!("{}.keystore.json", bare(&chain_tx::ids::key_id(2, public)));
        let refused = || match KeystoreSigner::open(&d, &keys_cfg, &net) {
            Err(SignerError::Keystore(m)) => m,
            other => panic!("not refused: {other:?}"),
        };
        let public = MessageKey::from_seed(&[1; 32]).public();
        let other = MessageKey::from_seed(&[2; 32]).public();
        let ks = Keystore::encrypt_seed(&[1; 32], &public, "pw").unwrap();
        // Another key's public key stored beside the seed.
        let wrong = Keystore::encrypt_seed(&[1; 32], &other, "pw").unwrap();
        std::fs::write(dir.join(name(&public)), wrong.to_json()).unwrap();
        let m = refused();
        assert!(m.contains(&name(&public)) && m.contains("not its seed's"), "{m}");
        // The seed's own keystore under another key's name.
        std::fs::remove_file(dir.join(name(&public))).unwrap();
        std::fs::write(dir.join(name(&other)), ks.to_json()).unwrap();
        assert!(refused().contains("not the key's keyId"));
        // Under its own name it opens; with a second keystore beside it, not.
        std::fs::remove_file(dir.join(name(&other))).unwrap();
        std::fs::write(dir.join(name(&public)), ks.to_json()).unwrap();
        assert_eq!(KeystoreSigner::open(&d, &keys_cfg, &net).unwrap().session_key(), Some(public));
        std::fs::write(dir.join(name(&other)), wrong.to_json()).unwrap();
        assert!(refused().contains("more than one session key"));
        let mem = KeystoreSigner::in_memory(&d, &net, vec![]).unwrap().with_session_seed(&[1; 32]);
        assert_eq!(mem.session_key_id(), Some(chain_tx::ids::key_id(2, &public)));
        let _ = std::fs::remove_dir_all(d.root());
    }

    /// A signer that holds no session key makes none while `keys/session/`
    /// holds a keystore, one written since it opened: it refuses, naming
    /// the folder, and the folder still holds that one file, which the next
    /// open opens. Must-fail: make_session_key without that check.
    #[test]
    fn a_session_key_isnt_made_beside_a_keystore_already_there() {
        let d = temp("session-there");
        let net = NetworkParams::devnet("signer").unwrap();
        let keys_cfg = KeysSection::default();
        let pw = d.password(&keys_cfg.password_file);
        std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
        std::fs::write(&pw, "pw\n").unwrap();
        let s = KeystoreSigner::open(&d, &keys_cfg, &net).unwrap();
        let dir = d.keys().join("session");
        std::fs::create_dir_all(&dir).unwrap();
        let public = MessageKey::from_seed(&[1; 32]).public();
        let name = format!("{}.keystore.json", bare(&chain_tx::ids::key_id(2, &public)));
        let ks = Keystore::encrypt_seed(&[1; 32], &public, "pw").unwrap();
        std::fs::write(dir.join(&name), ks.to_json()).unwrap();
        let m = match s.make_session_key() {
            Err(SignerError::Keystore(m)) => m,
            other => panic!("made beside it: {other:?}"),
        };
        assert!(m.contains(&dir.display().to_string()) && m.contains("is there already"), "{m}");
        assert_eq!(s.session_key(), None, "none held");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "that one file still");
        drop(s);
        assert_eq!(KeystoreSigner::open(&d, &keys_cfg, &net).unwrap().session_key(), Some(public));
        let _ = std::fs::remove_dir_all(d.root());
    }

    /// A session keystore that can't be read fails open, naming the file.
    /// Must-fail: the read error without the file's name.
    #[test]
    fn a_session_keystore_that_cant_be_read_fails_open_naming_it() {
        let d = temp("session-unread");
        let net = NetworkParams::devnet("signer").unwrap();
        let keys_cfg = KeysSection::default();
        let pw = d.password(&keys_cfg.password_file);
        std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
        std::fs::write(&pw, "pw\n").unwrap();
        let file = d.keys().join("session").join("unread.keystore.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"\xff\xfe").unwrap();
        let m = match KeystoreSigner::open(&d, &keys_cfg, &net) {
            Err(SignerError::Keystore(m)) => m,
            other => panic!("not refused, naming the file: {other:?}"),
        };
        assert!(m.contains(&file.display().to_string()), "{m}");
        let _ = std::fs::remove_dir_all(d.root());
    }
}
