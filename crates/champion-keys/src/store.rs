//! Piece files.
//!
//! One file per seat per term, in a folder of its own apart from the
//! validator's keys: `<folder>/<championId>/<term>/seat-<n>.piece`. A file
//! holds the seat's share of the key with the public part, encrypted at
//! rest under a key derived with scrypt from the machine's password file,
//! at the cost the validator's keystores use, but in a format of its own
//! rather than the keystores' EIP-2335 one. That protects a copied file or
//! disk image. It doesn't protect a running machine that someone controls.
//!
//! The files of one term share their salt, so one scrypt run serves them
//! all: a validator holding 26 seats of a champion derives one key at
//! startup, not 26. Each file still has a nonce of its own.
//!
//! Pieces are never backed up. A lost piece costs liveness margin until
//! the term ends, as if its holder were away; a piece in a backup is a
//! copy that outlives the term's deletion. When the next key is in force
//! the term's folder is deleted ([`ShareStore::delete_term`]). Nothing
//! here, or anywhere in the crate, writes a nonce of a signing round.
//!
//! A file is `"6529CK01" | log2 of scrypt's n (1) | salt (32) | nonce (12)
//! | ChaCha20-Poly1305 ciphertext`, with the header, the champion, the term
//! and the seat as associated data, so a file moved to another seat's or
//! term's name does not open.
//!
//! The signing service's two keys sit in the same folder, under the same
//! password: `<folder>/service-<network>.keys`, the same format with
//! `"6529CS01"` and the network as associated data. Beside them,
//! `<folder>/record-<network>-<validator key>.rec` holds each record that
//! names them, which is public. A record is published only once both are on
//! disk ([`crate::service::SaveRecord`]), so a node that restarts reads back
//! the keys its record names, and a record found without its keys file
//! stops the start rather than make new keys
//! ([`ShareStore::open_service_keys`]): either way no other keys are
//! published for the same validator key. Neither file is backed up; a
//! copy of the record, which holds no secret, is written apart from them
//! ([`write_record`]).
//!
//! The round 1s this node saved for the newest attempt it saved any for
//! sit in the term's folder too, so they go with the term:
//! `<folder>/<championId>/<term>/round1s-<network>.sent`, which is
//! `"6529CR01" | count (2) | count x (length (4) | envelope)`, each
//! envelope as [`crate::wire::Envelope::encode`] writes it, under the
//! counter 0. They are public, so the file is not encrypted. They are
//! written before any of them is sent ([`crate::service::Round1s`]), so a
//! node that restarts reads back the newest attempt it saved round 1s
//! for, and signs none for that attempt or an earlier one. A file that
//! doesn't read stops the start ([`ShareStore::load_round1s`]).
//!
//! Every file is written to a new name, synced, renamed over the old one,
//! and then its folder is synced, so the new name survives a power cut
//! (`replace`). A folder made for the first write into it is synced into
//! its parent the same way, each missing folder above it too (`make_dir`).

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use chain_tx::hash::B32;
use chain_tx::schema::Reader;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::msgkey::ServiceKeys;
use crate::sign::KeyShare;
use crate::wire::{body_cap, Envelope, Kind, ENVELOPE_FIXED_LEN};
use crate::{put_bytes, Error, Seat};

/// The first bytes of every piece file.
pub const MAGIC: &[u8; 8] = b"6529CK01";
/// The first bytes of a service's keys file.
pub const KEYS_MAGIC: &[u8; 8] = b"6529CS01";
/// The first bytes of a file of this node's round 1s.
pub const ROUND1S_MAGIC: &[u8; 8] = b"6529CR01";
/// scrypt's cost for new files, `n = 2^18` with `r = 8`, `p = 1`: the
/// validator's keystore default.
pub const DEFAULT_LOG_N: u8 = 18;
/// The costs a file may name. The upper bound keeps a planted file from
/// making scrypt run for minutes.
const LOG_N_RANGE: std::ops::RangeInclusive<u8> = 10..=20;
const HEADER: usize = 8 + 1 + 32 + 12;

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

/// A file key already derived: its scrypt cost, its salt and the key.
type FileKey = (u8, [u8; 32], Zeroizing<[u8; 32]>);

/// The piece files of one machine.
pub struct ShareStore {
    dir: PathBuf,
    password: Zeroizing<Vec<u8>>,
    log_n: u8,
    /// File keys already derived, by scrypt cost and salt.
    keys: Mutex<Vec<FileKey>>,
}

impl ShareStore {
    /// Files under `dir`, encrypted under `password` (the machine's
    /// password file's contents) at the default cost.
    pub fn new(dir: impl Into<PathBuf>, password: &[u8]) -> ShareStore {
        ShareStore {
            dir: dir.into(),
            password: Zeroizing::new(password.to_vec()),
            log_n: DEFAULT_LOG_N,
            keys: Mutex::new(Vec::new()),
        }
    }

    /// The same at another scrypt cost, `n = 2^log_n`, from 10 to 20. Tests
    /// use 10.
    pub fn with_cost(dir: impl Into<PathBuf>, password: &[u8], log_n: u8) -> Result<ShareStore, Error> {
        if !LOG_N_RANGE.contains(&log_n) {
            return Err(Error::Params("scrypt cost"));
        }
        Ok(ShareStore { log_n, ..ShareStore::new(dir, password) })
    }

    /// How many file keys this store has derived, one a salt and cost:
    /// the scrypt runs it made.
    pub fn scrypt_runs(&self) -> usize {
        self.keys.lock().map(|k| k.len()).unwrap_or(0)
    }

    /// The folder of one champion's term.
    pub fn term_dir(&self, champion: &B32, term: u64) -> PathBuf {
        let hex = chain_tx::hash::hex(champion);
        self.dir.join(hex.trim_start_matches("0x")).join(term.to_string())
    }

    /// The file of one seat.
    pub fn path(&self, champion: &B32, term: u64, seat: Seat) -> PathBuf {
        self.term_dir(champion, term).join(format!("seat-{seat}.piece"))
    }

    /// The file key for a salt and cost: derived once, then kept.
    fn cipher(&self, salt: &[u8; 32], log_n: u8) -> Result<ChaCha20Poly1305, Error> {
        let mut keys = self.keys.lock().map_err(|_| Error::Params("file key cache"))?;
        if let Some((_, _, key)) = keys.iter().find(|(n, s, _)| *n == log_n && s == salt) {
            return ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Error::Params("file key"));
        }
        let params = scrypt::Params::new(log_n, 8, 1, 32).map_err(|_| Error::Params("scrypt cost"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(&self.password, salt, &params, &mut key[..]).map_err(|_| Error::Params("scrypt output"))?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Error::Params("file key"))?;
        keys.push((log_n, *salt, key));
        Ok(cipher)
    }

    /// The salt of a term's files: the one a file already in the term's
    /// folder uses at this store's cost, or a fresh one for the first.
    fn term_salt<R: RngCore + CryptoRng>(&self, dir: &Path, rng: &mut R) -> [u8; 32] {
        let mut salt = [0u8; 32];
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension() != Some(std::ffi::OsStr::new("piece")) {
                    continue;
                }
                if let Ok(file) = fs::read(&path) {
                    if file.len() >= HEADER && file[..8] == MAGIC[..] && file[8] == self.log_n {
                        salt.copy_from_slice(&file[9..41]);
                        return salt;
                    }
                }
            }
        }
        rng.fill_bytes(&mut salt);
        salt
    }

    /// Writes a seat's share: to a new file in the same folder, synced,
    /// then renamed over the seat's file. On Unix only the user that wrote
    /// it can read it.
    pub fn save<R: RngCore + CryptoRng>(
        &self,
        champion: &B32,
        term: u64,
        share: &KeyShare,
        rng: &mut R,
    ) -> Result<PathBuf, Error> {
        let dir = self.term_dir(champion, term);
        make_dir(&dir)?;
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(MAGIC);
        header.push(self.log_n);
        let salt = self.term_salt(&dir, rng);
        header.extend_from_slice(&salt);
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        header.extend_from_slice(&nonce);
        let plain = share.to_bytes()?;
        let aad = associated(&header, champion, term, share.seat());
        let ciphertext = self
            .cipher(&salt, self.log_n)?
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad })
            .map_err(|_| Error::Params("file encryption"))?;
        let mut file = header;
        file.extend_from_slice(&ciphertext);
        let path = self.path(champion, term, share.seat());
        let new = path.with_extension("piece.new");
        write_private(&new, &file)?;
        replace(&new, &path)?;
        Ok(path)
    }

    /// Reads a seat's share. A wrong password, a changed byte or a file
    /// under another seat's or term's name fails.
    pub fn load(&self, champion: &B32, term: u64, seat: Seat) -> Result<KeyShare, Error> {
        let file = fs::read(self.path(champion, term, seat)).map_err(io)?;
        if file.len() < HEADER + 16 {
            return Err(Error::Malformed("piece file"));
        }
        let (header, ciphertext) = file.split_at(HEADER);
        if header[..8] != MAGIC[..] {
            return Err(Error::Malformed("piece file"));
        }
        let log_n = header[8];
        if !LOG_N_RANGE.contains(&log_n) {
            return Err(Error::Malformed("piece file's scrypt cost"));
        }
        let aad = associated(header, champion, term, seat);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[9..41]);
        let plain = self
            .cipher(&salt, log_n)?
            .decrypt(Nonce::from_slice(&header[41..HEADER]), Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| {
                Error::Io("the piece file does not open: wrong password, or a changed or moved file".into())
            })?;
        let share = KeyShare::from_bytes(&Zeroizing::new(plain))?;
        if share.seat() != seat {
            return Err(Error::Malformed("piece file of another seat"));
        }
        Ok(share)
    }

    /// The file of the service's two keys on one network.
    pub fn service_keys_path(&self, network_id: &B32) -> PathBuf {
        let n = chain_tx::hash::hex(network_id);
        self.dir.join(format!("service-{}.keys", n.trim_start_matches("0x")))
    }

    /// The file of the record one validator key signed on one network.
    pub fn record_path(&self, network_id: &B32, key_id: &B32) -> PathBuf {
        self.dir.join(record_file(network_id, key_id))
    }

    /// The salt of the keys file already there at this store's cost, or a
    /// fresh one, so writing the keys again costs no second scrypt run.
    fn keys_salt<R: RngCore + CryptoRng>(&self, path: &Path, rng: &mut R) -> [u8; 32] {
        let mut salt = [0u8; 32];
        if let Ok(file) = fs::read(path) {
            if file.len() >= HEADER && file[..8] == KEYS_MAGIC[..] && file[8] == self.log_n {
                salt.copy_from_slice(&file[9..41]);
                return salt;
            }
        }
        rng.fill_bytes(&mut salt);
        salt
    }

    /// Writes the service's two keys for one network: to a new file,
    /// synced, then renamed over the old one, as a seat's file is.
    pub fn save_service_keys<R: RngCore + CryptoRng>(
        &self,
        network_id: &B32,
        keys: &ServiceKeys,
        rng: &mut R,
    ) -> Result<PathBuf, Error> {
        make_dir(&self.dir)?;
        let path = self.service_keys_path(network_id);
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(KEYS_MAGIC);
        header.push(self.log_n);
        let salt = self.keys_salt(&path, rng);
        header.extend_from_slice(&salt);
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        header.extend_from_slice(&nonce);
        let plain = keys.to_bytes();
        let aad = keys_associated(&header, network_id);
        let ciphertext = self
            .cipher(&salt, self.log_n)?
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain[..], aad: &aad })
            .map_err(|_| Error::Params("file encryption"))?;
        let mut file = header;
        file.extend_from_slice(&ciphertext);
        let new = path.with_extension("keys.new");
        write_private(&new, &file)?;
        replace(&new, &path)?;
        Ok(path)
    }

    /// Reads the service's two keys for one network back; `None` when
    /// none were written. A wrong password or a changed or moved file
    /// fails, and the node then doesn't start the service rather than
    /// publish other keys.
    ///
    /// The start reads them through [`ShareStore::open_service_keys`],
    /// which also stops when they are missing but a record is not.
    pub fn load_service_keys(&self, network_id: &B32) -> Result<Option<ServiceKeys>, Error> {
        let file = match fs::read(self.service_keys_path(network_id)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if file.len() < HEADER + 16 || file[..8] != KEYS_MAGIC[..] {
            return Err(Error::Malformed("service keys file"));
        }
        let (header, ciphertext) = file.split_at(HEADER);
        let log_n = header[8];
        if !LOG_N_RANGE.contains(&log_n) {
            return Err(Error::Malformed("service keys file's scrypt cost"));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[9..41]);
        let aad = keys_associated(header, network_id);
        let plain = Zeroizing::new(
            self.cipher(&salt, log_n)?
                .decrypt(Nonce::from_slice(&header[41..HEADER]), Payload { msg: ciphertext, aad: &aad })
                .map_err(|_| {
                    Error::Io("the service keys file does not open: wrong password, or a changed or moved file".into())
                })?,
        );
        let bytes: &[u8; 64] = plain.as_slice().try_into().map_err(|_| Error::Malformed("service keys file"))?;
        Ok(Some(ServiceKeys::from_bytes(bytes)))
    }

    /// The service's two keys for one network at the start: read back
    /// when they were written (the bool is then true), new ones when no
    /// record of the network was ever written either, in this store's
    /// folder or in `copies`, the folder of the records' copies. A record
    /// there without the keys file means the keys were lost, and new keys
    /// would publish a second record for the same validator key, so that
    /// fails, as a keys file that doesn't open does.
    pub fn open_service_keys<R: RngCore + CryptoRng>(
        &self,
        network_id: &B32,
        copies: &Path,
        rng: &mut R,
    ) -> Result<(ServiceKeys, bool), Error> {
        if let Some(keys) = self.load_service_keys(network_id)? {
            return Ok((keys, true));
        }
        for dir in [self.dir.as_path(), copies] {
            if let Some(found) = first_record(dir, network_id)? {
                return Err(Error::Io(format!(
                    "{} is there but the service's keys file is not; new keys would publish a second record",
                    found.display()
                )));
            }
        }
        Ok((ServiceKeys::generate(rng), false))
    }

    /// Writes a record beside the service's keys ([`write_record`]).
    pub fn save_record(&self, network_id: &B32, key_id: &B32, record: &[u8]) -> Result<PathBuf, Error> {
        write_record(&self.dir, network_id, key_id, record)
    }

    /// The file of this node's round 1s for one champion's term on one
    /// network, in the term's folder.
    pub fn round1s_path(&self, network_id: &B32, champion: &B32, term: u64) -> PathBuf {
        let n = chain_tx::hash::hex(network_id);
        self.term_dir(champion, term).join(format!("round1s-{}.sent", n.trim_start_matches("0x")))
    }

    /// Writes this node's round 1s of one attempt over those of the attempt
    /// before: to a new file, synced, then renamed over the old one, as a
    /// seat's file is ([`crate::service::SaveRound1s`]). Each is kept as
    /// [`Envelope::encode`] writes it: the signed message under the counter
    /// 0, not the one it is sent under. They must be round 1s of one
    /// session, at most one a seat.
    pub fn save_round1s(&self, round1s: &[Envelope]) -> Result<PathBuf, Error> {
        let file = round1s_file(round1s)?;
        let session = round1s[0].session;
        make_dir(&self.term_dir(&session.champion_id, session.term))?;
        let path = self.round1s_path(&session.network_id, &session.champion_id, session.term);
        let new = path.with_extension("sent.new");
        write_private(&new, &file)?;
        replace(&new, &path)?;
        Ok(path)
    }

    /// This node's round 1s for one champion's term on one network, as
    /// [`ShareStore::save_round1s`] wrote them, or none if no file is
    /// there. A file that doesn't parse is an error, and so is one that
    /// holds more round 1s than the committee's `seats`, an envelope longer
    /// than the largest round 1 at `threshold` ([`crate::wire::body_cap`]),
    /// or a message that isn't a round 1 of this network, champion and term,
    /// all of one attempt and at most one a seat. A file longer than the
    /// largest round 1 of every seat is refused without being read in full.
    /// A node that can't read its round 1s must not start: it could sign a
    /// second round 1 for an attempt it was in.
    pub fn load_round1s(
        &self,
        network_id: &B32,
        champion: &B32,
        term: u64,
        seats: u16,
        threshold: u16,
    ) -> Result<Vec<Envelope>, Error> {
        let f = match fs::File::open(self.round1s_path(network_id, champion, term)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(e)),
        };
        // One byte over the cap tells a file that is longer.
        let cap = round1s_cap(seats, threshold);
        let mut file = Vec::new();
        f.take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1)).read_to_end(&mut file).map_err(io)?;
        if file.len() > cap {
            return Err(Error::Malformed("round 1s file: longer than the largest round 1 of every seat"));
        }
        parse_round1s(&file, network_id, champion, term, seats, threshold)
    }

    /// Deletes a term's files, its pieces and its round 1s: each overwritten
    /// with zeros, synced and removed, then the term's folder, then the
    /// champion's folder if it is empty. Returns how many files went.
    /// Overwriting is best effort: a disk may keep old blocks elsewhere.
    /// The design doesn't rely on it, since a kept piece fits a key the
    /// chain no longer accepts.
    pub fn delete_term(&self, champion: &B32, term: u64) -> Result<usize, Error> {
        let dir = self.term_dir(champion, term);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io(e)),
        };
        let mut deleted = 0;
        for entry in entries {
            let path = entry.map_err(io)?.path();
            if !path.is_file() {
                continue;
            }
            let len = fs::metadata(&path).map_err(io)?.len();
            let zeros = vec![0u8; usize::try_from(len).unwrap_or(0).min(1 << 20)];
            let mut f = fs::OpenOptions::new().write(true).open(&path).map_err(io)?;
            f.write_all(&zeros).map_err(io)?;
            f.sync_all().map_err(io)?;
            drop(f);
            fs::remove_file(&path).map_err(io)?;
            deleted += 1;
        }
        fs::remove_dir(&dir).map_err(io)?;
        if let Some(champion_dir) = dir.parent() {
            // Fails, and is meant to, while another term's folder is there.
            let _ = fs::remove_dir(champion_dir);
        }
        Ok(deleted)
    }
}

fn associated(header: &[u8], champion: &B32, term: u64, seat: Seat) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 42);
    aad.extend_from_slice(header);
    aad.extend_from_slice(champion);
    aad.extend_from_slice(&term.to_be_bytes());
    aad.extend_from_slice(&seat.to_be_bytes());
    aad
}

fn keys_associated(header: &[u8], network_id: &B32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 32);
    aad.extend_from_slice(header);
    aad.extend_from_slice(network_id);
    aad
}

/// A record's file name: `record-<network>-<validator key>.rec`.
pub fn record_file(network_id: &B32, key_id: &B32) -> String {
    let k = chain_tx::hash::hex(key_id);
    format!("{}{}.rec", record_prefix(network_id), k.trim_start_matches("0x"))
}

/// The file [`ShareStore::save_round1s`] writes: round 1s of one session,
/// at least one and at most one a seat.
fn round1s_file(round1s: &[Envelope]) -> Result<Vec<u8>, Error> {
    let Some(first) = round1s.first() else { return Err(Error::Params("no round 1 to save")) };
    let mut seats = std::collections::BTreeSet::new();
    if round1s.iter().any(|e| e.session != first.session || e.kind != Kind::Round1 || !seats.insert(e.seat)) {
        return Err(Error::Params("round 1s of one attempt, one a seat"));
    }
    let count = u16::try_from(round1s.len()).map_err(|_| Error::Params("round 1 count"))?;
    let mut file = ROUND1S_MAGIC.to_vec();
    file.extend_from_slice(&count.to_be_bytes());
    for e in round1s {
        put_bytes(&mut file, &e.encode()?)?;
    }
    Ok(file)
}

/// The longest a round 1 envelope can be at `seats` and `threshold`.
fn longest_round1(seats: u16, threshold: u16) -> usize {
    ENVELOPE_FIXED_LEN + body_cap(Kind::Round1, seats, threshold)
}

/// The longest a round 1s file can be: its first bytes, the count, and for
/// every seat a length and the longest round 1.
fn round1s_cap(seats: u16, threshold: u16) -> usize {
    ROUND1S_MAGIC.len() + 2 + usize::from(seats) * (4 + longest_round1(seats, threshold))
}

/// The round 1s of a file [`ShareStore::save_round1s`] wrote, each checked
/// as [`ShareStore::load_round1s`] says.
fn parse_round1s(
    file: &[u8],
    network_id: &B32,
    champion: &B32,
    term: u64,
    seats: u16,
    threshold: u16,
) -> Result<Vec<Envelope>, Error> {
    let bad = |_: u16| Error::Malformed("round 1s file");
    let Some(rest) = file.strip_prefix(&ROUND1S_MAGIC[..]) else { return Err(Error::Malformed("round 1s file")) };
    let mut r = Reader::new(rest);
    let count = r.u16().map_err(bad)?;
    if count == 0 {
        return Err(Error::Malformed("round 1s file: no round 1 in it"));
    }
    if count > seats {
        return Err(Error::Malformed("round 1s file: more round 1s than seats"));
    }
    let longest = u32::try_from(longest_round1(seats, threshold)).map_err(|_| Error::Params("round 1 cap"))?;
    let mut round1s: Vec<Envelope> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let len = r.len_prefix(longest).map_err(bad)?;
        let e = Envelope::decode(r.take(len).map_err(bad)?)?;
        let ours = e.kind == Kind::Round1
            && e.session.network_id == *network_id
            && e.session.champion_id == *champion
            && e.session.term == term
            && e.seat < seats
            && round1s.first().is_none_or(|f| f.session.attempt == e.session.attempt)
            && !round1s.iter().any(|o| o.seat == e.seat);
        if !ours {
            return Err(Error::Malformed("round 1s file: a message not one of an attempt's round 1s here"));
        }
        round1s.push(e);
    }
    r.finish().map_err(bad)?;
    Ok(round1s)
}

/// The start of every record file's name on one network.
fn record_prefix(network_id: &B32) -> String {
    let n = chain_tx::hash::hex(network_id);
    format!("record-{}-", n.trim_start_matches("0x"))
}

/// The first record file of a network in `dir`, if any; a missing folder
/// holds none.
fn first_record(dir: &Path, network_id: &B32) -> Result<Option<PathBuf>, Error> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let prefix = record_prefix(network_id);
    for entry in entries {
        let path = entry.map_err(io)?.path();
        let named =
            path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".rec"));
        if named && path.is_file() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// Writes a record, which is public, into `dir`: to a new file, synced,
/// then renamed over the old one. The node writes one beside the service's
/// keys and a copy in a folder that holds no secret.
pub fn write_record(dir: &Path, network_id: &B32, key_id: &B32, record: &[u8]) -> Result<PathBuf, Error> {
    make_dir(dir)?;
    let path = dir.join(record_file(network_id, key_id));
    let new = path.with_extension("rec.new");
    write_private(&new, record)?;
    replace(&new, &path)?;
    Ok(path)
}

/// Renames a written and synced file over the old one, then syncs what
/// keeps the new name. On Unix that is the folder, opened and synced. The
/// standard library opens no folder for syncing elsewhere, and the crate
/// takes no unsafe code for the system's write-through rename, so there
/// the renamed file is synced again: its data and its own metadata, with
/// the name left to the file system's journal. The devnets that run the
/// service so far run on Linux.
fn replace(new: &Path, path: &Path) -> Result<(), Error> {
    fs::rename(new, path).map_err(io)?;
    #[cfg(unix)]
    let synced = path.parent().map_or(Ok(()), sync_folder);
    #[cfg(not(unix))]
    let synced = fs::OpenOptions::new().write(true).open(path).and_then(|f| f.sync_all());
    synced.map_err(io)
}

/// Makes `dir` and every missing folder above it, then syncs each new
/// folder into its parent, the topmost first, so a folder made for a first
/// write survives a power cut as the file's name does (`replace`). A
/// folder already there costs one check and no sync. The node makes its
/// service's folders with it too, before any write.
pub fn make_dir(dir: &Path) -> Result<(), Error> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut made = Vec::new();
    let mut next = Some(dir);
    while let Some(d) = next {
        if d.as_os_str().is_empty() || d.exists() {
            break;
        }
        made.push(d.to_path_buf());
        next = d.parent();
    }
    fs::create_dir_all(dir).map_err(io)?;
    for d in made.iter().rev() {
        let parent = d.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        sync_folder(parent).map_err(io)?;
    }
    Ok(())
}

/// Syncs a folder, so the names in it survive a power cut. On Unix only:
/// the standard library opens no folder for syncing elsewhere.
#[cfg(unix)]
fn sync_folder(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_folder(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgkey::MessageKey;
    use crate::Session;

    const NETWORK: B32 = [1; 32];
    const CHAMPION: B32 = [2; 32];
    const TERM: u64 = 3;

    fn round1(attempt: u32, seat: Seat, body_len: usize) -> Envelope {
        let session = Session { network_id: NETWORK, champion_id: CHAMPION, term: TERM, attempt };
        Envelope::new(session, Kind::Round1, seat, vec![7; body_len], &MessageKey::from_seed(&[9; 32])).unwrap()
    }

    /// A file of these envelopes, whatever they are.
    fn file_of(envelopes: &[Envelope]) -> Vec<u8> {
        let mut file = ROUND1S_MAGIC.to_vec();
        file.extend_from_slice(&u16::try_from(envelopes.len()).unwrap().to_be_bytes());
        for e in envelopes {
            put_bytes(&mut file, &e.encode().unwrap()).unwrap();
        }
        file
    }

    fn parse(file: &[u8]) -> Result<Vec<Envelope>, Error> {
        parse_round1s(file, &NETWORK, &CHAMPION, TERM, 16, 11)
    }

    /// A file of one attempt's round 1s reads back as written. Every other
    /// file is refused: other first bytes, no round 1 or more than the 16
    /// seats, an envelope longer than the largest round 1 at threshold 11,
    /// a message of another kind, attempt, network, champion or term, a
    /// seat outside the committee, two for one seat, bytes that are no
    /// envelope, and a file cut short or with bytes after the last. A count
    /// of none or over the seats is refused by the count's own check, which
    /// bounds the parse, not by a parse that runs short after it.
    #[test]
    fn round1s_round_trip_and_refuse_a_bad_file() {
        let largest = body_cap(Kind::Round1, 16, 11);
        let good = vec![round1(4, 1, 423), round1(4, 5, 423), round1(4, 9, largest)];
        let file = round1s_file(&good).unwrap();
        assert_eq!(file, file_of(&good));
        assert_eq!(parse(&file).unwrap(), good);

        let mut other_magic = file.clone();
        other_magic[7] ^= 1;
        let mut seventeen = file.clone();
        seventeen[8..10].copy_from_slice(&17u16.to_be_bytes());
        let mut junk = file_of(&[]);
        junk[8..10].copy_from_slice(&1u16.to_be_bytes());
        put_bytes(&mut junk, b"junk").unwrap();
        let mut trailing = file.clone();
        trailing.push(0);
        let other = |f: fn(&mut Envelope)| {
            let mut e = round1(4, 3, 423);
            f(&mut e);
            file_of(&[round1(4, 1, 423), e])
        };
        assert_eq!(parse(&file_of(&[])), Err(Error::Malformed("round 1s file: no round 1 in it")));
        assert_eq!(parse(&seventeen), Err(Error::Malformed("round 1s file: more round 1s than seats")));
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("other first bytes", other_magic),
            ("an envelope over the largest round 1", file_of(&[round1(4, 1, largest + 1)])),
            ("another kind", other(|e| e.kind = Kind::Round2)),
            ("another attempt", other(|e| e.session.attempt = 5)),
            ("another network", other(|e| e.session.network_id = [8; 32])),
            ("another champion", other(|e| e.session.champion_id = [8; 32])),
            ("another term", other(|e| e.session.term = TERM + 1)),
            ("a seat outside the committee", other(|e| e.seat = 16)),
            ("two for one seat", other(|e| e.seat = 1)),
            ("bytes that are no envelope", junk),
            ("cut short", file[..file.len() - 1].to_vec()),
            ("bytes after the last", trailing),
        ];
        for (what, file) in bad {
            assert!(parse(&file).is_err(), "{what}");
        }

        // Only one attempt's round 1s, at most one a seat, are written.
        assert!(round1s_file(&[]).is_err());
        assert!(round1s_file(&[round1(4, 1, 423), round1(5, 5, 423)]).is_err());
        assert!(round1s_file(&[round1(4, 1, 423), round1(4, 1, 400)]).is_err());
        let mut round2 = round1(4, 5, 423);
        round2.kind = Kind::Round2;
        assert!(round1s_file(&[round1(4, 1, 423), round2]).is_err());
    }
}
