//! The chain authorizations holders signed before the chain starts (the
//! lane's ruling, 11 Nov): kept on disk until a genesis cut takes them
//! into the first roster, or, after T0, the node sends them.
//!
//! Each network's are under `<data>/chain/collected/<tag>/`, `<tag>` being
//! the first 8 bytes of its NETWORK_ID as 16 lower-case hex digits, since
//! an authorization signs one network. A wallet has one file there,
//! `<wallet>.auth`, the AUTH item's bytes (CHAIN-SPEC 8.1). A later
//! authorization replaces it only with a higher `authVersion`, the order
//! the chain applies them in, so the file holds the wallet's latest. Each
//! write goes to a file of its own beside it and is then renamed into
//! place, so a reader sees the old authorization or the new one, never
//! part of either.
//!
//! The store checks only that each file is the AUTH item of the wallet it
//! is named for; the routes check every authorization with chain-exec
//! before they keep it. One process writes (the node); others read, as
//! `validator chain authorization export` does.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chain_block::genesis::forms;
use chain_tx::consensus::{decode_auth_item, encode_auth_item, Authorization};
use chain_tx::hash::{hex, unhex, B32};

/// What `put` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    /// The wallet had none: it is kept.
    Stored,
    /// The wallet's earlier one, of `authVersion` `was`, is replaced.
    Replaced { was: u64 },
    /// The wallet's kept one has `authVersion` `have`, at or above this
    /// one's: nothing changes.
    Kept { have: u64 },
}

/// Why the store can't answer.
#[derive(Debug)]
pub enum Error {
    Io(PathBuf, std::io::Error),
    /// A file that isn't the AUTH item of the wallet it is named for.
    Corrupt(PathBuf, String),
    /// An authorization that doesn't encode as an AUTH item.
    Encode(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Error::Corrupt(p, why) => write!(f, "{}: {why}", p.display()),
            Error::Encode(why) => write!(f, "the authorization does not encode: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// One network's collected authorizations.
#[derive(Debug)]
pub struct Collected {
    dir: PathBuf,
    network_id: B32,
    /// A `put` reads, compares and writes under it, so two writes of one
    /// wallet can't both pass the version check.
    write: Mutex<()>,
}

/// The suffix of a kept file; any other file in the folder is not read.
const SUFFIX: &str = ".auth";

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Io(p.to_path_buf(), e)
}

impl Collected {
    /// The folder of network `network_id`'s collected authorizations under
    /// the data folder `data`.
    pub fn dir_of(data: &Path, network_id: &B32) -> PathBuf {
        data.join("chain").join("collected").join(&hex(&network_id[..8])[2..])
    }

    /// The store of network `network_id` under the data folder `data`,
    /// made if it isn't there.
    pub fn open(data: &Path, network_id: &B32) -> Result<Collected, Error> {
        let dir = Collected::dir_of(data, network_id);
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        Ok(Collected { dir, network_id: *network_id, write: Mutex::new(()) })
    }

    fn path(&self, wallet: &[u8; 20]) -> PathBuf {
        self.dir.join(format!("{}{SUFFIX}", &hex(wallet)[2..]))
    }

    fn read(&self, path: &Path, wallet: &[u8; 20]) -> Result<Option<Authorization>, Error> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(path.to_path_buf(), e)),
        };
        let a = decode_auth_item(&bytes)
            .map_err(|r| Error::Corrupt(path.to_path_buf(), format!("not an AUTH item: {r}")))?;
        if a.wallet != *wallet {
            return Err(Error::Corrupt(path.to_path_buf(), format!("the authorization of {}", hex(&a.wallet))));
        }
        Ok(Some(a))
    }

    /// The wallet's kept authorization.
    pub fn get(&self, wallet: &[u8; 20]) -> Result<Option<Authorization>, Error> {
        self.read(&self.path(wallet), wallet)
    }

    /// Keeps `auth` unless the wallet's kept one has an `authVersion` at
    /// or above its own.
    pub fn put(&self, auth: &Authorization) -> Result<Put, Error> {
        let bytes = encode_auth_item(auth).map_err(|r| Error::Encode(r.to_string()))?;
        let _held = self.write.lock().unwrap_or_else(|p| p.into_inner());
        let path = self.path(&auth.wallet);
        let put = match self.read(&path, &auth.wallet)? {
            Some(have) if have.auth_version >= auth.auth_version => return Ok(Put::Kept { have: have.auth_version }),
            Some(was) => Put::Replaced { was: was.auth_version },
            None => Put::Stored,
        };
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp).map_err(io(&tmp))?;
            f.write_all(&bytes).and_then(|()| f.sync_all()).map_err(io(&tmp))?;
        }
        std::fs::rename(&tmp, &path).map_err(io(&path))?;
        Ok(put)
    }

    /// Every kept authorization, ascending by wallet.
    pub fn all(&self) -> Result<Vec<Authorization>, Error> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(io(&self.dir))? {
            let path = entry.map_err(io(&self.dir))?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(SUFFIX)) else {
                continue;
            };
            let wallet: [u8; 20] = unhex(name)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| Error::Corrupt(path.clone(), "not named for a wallet".into()))?;
            if let Some(a) = self.read(&path, &wallet)? {
                out.push(a);
            }
        }
        out.sort_by_key(|a| a.wallet);
        Ok(out)
    }

    /// The release cut's input: every kept authorization in the
    /// authorizations file's form (`chain_block::genesis::forms`), which
    /// `chain-schedule genesis-roster` reads.
    pub fn export(&self) -> Result<serde_json::Value, Error> {
        forms::authorizations_json(&self.network_id, &self.all()?).map_err(Error::Encode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::consensus::AuthKey;
    use chain_tx::hash::keccak256;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chain-node-collected-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn auth(wallet: u8, version: u64) -> Authorization {
        Authorization {
            wallet: [wallet; 20],
            principal: [0; 32],
            auth_version: version,
            ref_block_number: 24_000_000,
            ref_block_hash: keccak256(b"collected"),
            machine_group: [0; 32],
            keys: vec![AuthKey { pubkey: [wallet; 48], share: 1, pop: [wallet; 96] }],
            limited_key: None,
            wallet_signature: [wallet; 65],
        }
    }

    #[test]
    fn a_wallet_keeps_its_latest() {
        let d = temp("latest");
        let nid = keccak256(b"collected network");
        let s = Collected::open(&d, &nid).unwrap();
        assert_eq!(s.get(&[1; 20]).unwrap(), None);
        assert_eq!(s.put(&auth(1, 5)).unwrap(), Put::Stored);
        // A higher authVersion replaces it; the same or a lower one changes
        // nothing.
        assert_eq!(s.put(&auth(1, 9)).unwrap(), Put::Replaced { was: 5 });
        assert_eq!(s.put(&auth(1, 9)).unwrap(), Put::Kept { have: 9 });
        assert_eq!(s.put(&auth(1, 7)).unwrap(), Put::Kept { have: 9 });
        assert_eq!(s.get(&[1; 20]).unwrap(), Some(auth(1, 9)));
        // A store opened again reads what the first kept.
        let again = Collected::open(&d, &nid).unwrap();
        assert_eq!(again.get(&[1; 20]).unwrap(), Some(auth(1, 9)));
    }

    #[test]
    fn all_is_ascending_and_exports_the_forms_file() {
        let d = temp("all");
        let nid = keccak256(b"collected network");
        let s = Collected::open(&d, &nid).unwrap();
        for w in [9, 2, 5] {
            s.put(&auth(w, 1)).unwrap();
        }
        // A write a crash left behind is not read.
        std::fs::write(s.dir.join("0202.auth.77.tmp"), b"half").unwrap();
        assert_eq!(s.all().unwrap(), vec![auth(2, 1), auth(5, 1), auth(9, 1)]);
        let text = s.export().unwrap().to_string();
        assert_eq!(forms::read_authorizations(text.as_bytes(), &nid).unwrap(), s.all().unwrap());
        // Another network's store is another folder.
        let other = Collected::open(&d, &keccak256(b"another network")).unwrap();
        assert_eq!(other.all().unwrap(), vec![]);
        assert_ne!(other.dir, s.dir);
        assert!(s.dir.ends_with(&hex(&nid[..8])[2..]));
    }

    #[test]
    fn a_file_that_is_not_its_wallets_is_reported() {
        let d = temp("corrupt");
        let nid = keccak256(b"collected network");
        let s = Collected::open(&d, &nid).unwrap();
        s.put(&auth(3, 1)).unwrap();
        // Wallet 4's file holding wallet 3's authorization, and one that
        // isn't an AUTH item: each read names the file.
        std::fs::copy(s.path(&[3; 20]), s.path(&[4; 20])).unwrap();
        assert!(matches!(s.get(&[4; 20]), Err(Error::Corrupt(p, _)) if p == s.path(&[4; 20])));
        assert!(s.all().is_err());
        std::fs::write(s.path(&[4; 20]), b"not an item").unwrap();
        let e = s.get(&[4; 20]).unwrap_err();
        assert!(e.to_string().contains("not an AUTH item"), "{e}");
        std::fs::write(s.dir.join("zz.auth"), encode_auth_item(&auth(3, 1)).unwrap()).unwrap();
        std::fs::remove_file(s.path(&[4; 20])).unwrap();
        assert!(s.all().unwrap_err().to_string().contains("not named for a wallet"));
    }
}
