//! "Connect without Tor on this network" (B119): a home validator whose
//! Tor stays blocked after every way in failed may connect without Tor, on
//! the holder's explicit choice only, never by itself. The choice holds for
//! the network the computer was on when the holder made it: on any other
//! network the validator uses Tor again, and back on that one it connects
//! without Tor again.
//!
//! **Which network.** [`SystemSense`] reads the default route's gateway on
//! this computer (netdev: the routing table and the neighbour table, on
//! Windows, macOS and Linux): its link-layer (MAC) address, which stays the
//! same for one router or firewall and differs between networks; on a link
//! with no such addresses (a VPN, a point-to-point link), its IP addresses
//! and the interface's networks. While a gateway's MAC address is not known
//! yet, the network is unknown: never its addresses instead, which would
//! make one network read as two. Nothing is asked of the network itself.
//!
//! **Kept local.** Those facts never leave this module: they are not
//! logged, sent, or shown. The book (`<data>/network/without-tor.json`)
//! keeps only SHA-256 over a domain tag, a random salt made on this machine
//! and the facts, so the file names no router, and the same network has
//! another hash on every other installation.

use node_api::DataDir;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The book's file, under the data directory's `network/`.
pub const BOOK_FILE: &str = "without-tor.json";
/// What the book's hashes start with, so they match no other use of SHA-256.
const DOMAIN: &[u8] = b"6529-validator network without Tor v1\0";

/// What tells the network this computer is on from another.
pub trait NetworkSense: Send + Sync {
    /// The local facts that name the network the computer is on now
    /// (secret: hashed, never logged), or `None` when it has no default
    /// route or its gateway cannot be read.
    fn facts(&self) -> Option<String>;
}

/// The facts of this computer's default route ([`NetworkSense`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemSense;

impl NetworkSense for SystemSense {
    fn facts(&self) -> Option<String> {
        let iface = netdev::get_default_interface().ok()?;
        let gw = iface.gateway?;
        let real = |m: netdev::MacAddr| m != netdev::MacAddr::zero() && m != netdev::MacAddr::broadcast();
        if real(gw.mac_addr) {
            return Some(format!("gateway-mac {}", gw.mac_addr));
        }
        // An interface with a link-layer address whose gateway's is not
        // known yet (not in the neighbour table): unknown for now, never the
        // addresses instead, which would make the same network read as two.
        if iface.mac_addr.is_some_and(real) {
            return None;
        }
        let mut parts: Vec<String> = gw.ipv4.iter().map(ToString::to_string).collect();
        parts.extend(gw.ipv6.iter().map(ToString::to_string));
        if parts.is_empty() {
            return None;
        }
        parts.extend(iface.ipv4.iter().map(|n| format!("{}/{}", n.network(), n.prefix_len())));
        Some(format!("gateway-ip {}", parts.join(",")))
    }
}

/// The book's form on disk.
#[derive(serde::Serialize, serde::Deserialize)]
struct BookFile {
    format: u32,
    /// 32 random bytes, hex.
    salt: String,
    /// The hashes of the networks the holder chose, hex.
    networks: Vec<String>,
}

/// The networks the holder chose to connect without Tor on, and whether
/// the validator does so now.
pub struct WithoutTorHere {
    path: PathBuf,
    salt: [u8; 32],
    networks: Mutex<BTreeSet<[u8; 32]>>,
    sense: Box<dyn NetworkSense>,
    on: Arc<AtomicBool>,
}

impl std::fmt::Debug for WithoutTorHere {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WithoutTorHere").field("on", &self.is_on()).finish_non_exhaustive()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl WithoutTorHere {
    /// The book at `<data>/network/without-tor.json`, read now; a missing
    /// or unreadable one is an empty book with a new salt (written at the
    /// holder's first choice). `on` is the switch the outbound calls and
    /// the network read: true while connections go out without Tor.
    pub fn open(data: &DataDir, sense: Box<dyn NetworkSense>, on: Arc<AtomicBool>) -> Self {
        Self::at(&data.root().join("network").join(BOOK_FILE), sense, on)
    }

    /// The book at `path` (tests).
    pub fn at(path: &Path, sense: Box<dyn NetworkSense>, on: Arc<AtomicBool>) -> Self {
        let read = std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<BookFile>(&b).ok());
        let (salt, networks) = match read.and_then(|f| Some((unhex32(&f.salt)?, f.networks))) {
            Some((salt, nets)) => (salt, nets.iter().filter_map(|n| unhex32(n)).collect()),
            None => {
                let mut salt = [0u8; 32];
                if getrandom::fill(&mut salt).is_err() {
                    // No OS randomness: a salt from the clock and the
                    // process still keeps the hash from naming a router.
                    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                    salt = sha256(&[&t.as_nanos().to_le_bytes(), &std::process::id().to_le_bytes()]);
                }
                (salt, BTreeSet::new())
            }
        };
        WithoutTorHere { path: path.to_path_buf(), salt, networks: Mutex::new(networks), sense, on }
    }

    /// The switch: true while connections go out without Tor.
    pub fn switch(&self) -> Arc<AtomicBool> {
        self.on.clone()
    }

    /// Whether connections go out without Tor now.
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    /// Sets the switch (the network does it, as it changes its host).
    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
    }

    /// The hash of the network the computer is on now, or `None` when it
    /// cannot tell.
    fn current(&self) -> Option<[u8; 32]> {
        let facts = self.sense.facts()?;
        Some(sha256(&[DOMAIN, &self.salt, facts.as_bytes()]))
    }

    /// Whether the computer can tell which network it is on now.
    pub fn knows_network(&self) -> bool {
        self.current().is_some()
    }

    /// Whether the holder chose to connect without Tor on the network the
    /// computer is on now (false when it cannot tell which).
    pub fn chosen_here(&self) -> bool {
        let Some(id) = self.current() else { return false };
        self.networks.lock().unwrap_or_else(|e| e.into_inner()).contains(&id)
    }

    /// How many networks the book holds.
    pub fn networks(&self) -> usize {
        self.networks.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The holder's choice for the network the computer is on now: `true`
    /// adds it to the book, `false` removes it. The book is written before
    /// this returns.
    ///
    /// # Errors
    ///
    /// The computer cannot tell which network it is on; the book cannot be
    /// written.
    pub fn choose_here(&self, without_tor: bool) -> Result<(), String> {
        let id = self.current().ok_or_else(|| {
            "This validator can't tell which network this computer is on, so it can't keep the choice to this \
             network. It keeps using Tor."
                .to_string()
        })?;
        let mut nets = self.networks.lock().unwrap_or_else(|e| e.into_inner());
        let before = nets.clone();
        if without_tor {
            nets.insert(id);
        } else {
            nets.remove(&id);
        }
        if *nets == before {
            return Ok(());
        }
        if let Err(e) = self.write(&nets) {
            *nets = before;
            return Err(e);
        }
        Ok(())
    }

    /// The book's key of the network the computer is on now (hex), or
    /// `None` when it cannot tell: what the connect machine reads.
    pub fn current_key(&self) -> Option<String> {
        self.current().map(|k| hex(&k))
    }

    /// The book's keys (hex).
    pub fn keys(&self) -> Vec<String> {
        self.networks.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|n| hex(n)).collect()
    }

    /// The holder's choice for the network `key` (hex, from
    /// [`Self::current_key`] when the command came): `true` adds it,
    /// `false` removes it. The book is written before this returns.
    ///
    /// # Errors
    ///
    /// The key is not one of this book's; the book cannot be written.
    pub fn choose_key(&self, key: &str, without_tor: bool) -> Result<(), String> {
        let id = unhex32(key).ok_or_else(|| "not a network of this book".to_string())?;
        let mut nets = self.networks.lock().unwrap_or_else(|e| e.into_inner());
        let before = nets.clone();
        if without_tor {
            nets.insert(id);
        } else {
            nets.remove(&id);
        }
        if *nets == before {
            return Ok(());
        }
        if let Err(e) = self.write(&nets) {
            *nets = before;
            return Err(e);
        }
        Ok(())
    }

    fn write(&self, nets: &BTreeSet<[u8; 32]>) -> Result<(), String> {
        let f = BookFile { format: 1, salt: hex(&self.salt), networks: nets.iter().map(|n| hex(n)).collect() };
        let bytes = serde_json::to_vec_pretty(&f).map_err(|e| e.to_string())?;
        let dir = self.path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let io = |e: std::io::Error| format!("the choice could not be saved in {}: {e}", self.path.display());
        std::fs::create_dir_all(&dir).map_err(io)?;
        let tmp = dir.join(format!(".{BOOK_FILE}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, &bytes).map_err(io)?;
        std::fs::rename(&tmp, &self.path).map_err(io)
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A network the test sets.
    #[derive(Clone, Default)]
    pub(crate) struct Fake(pub Arc<Mutex<Option<String>>>);

    impl NetworkSense for Fake {
        fn facts(&self) -> Option<String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-net-without-tor-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("network").join(BOOK_FILE)
    }

    /// B119: the choice is kept for that network only, survives a
    /// restart, and the file holds no fact about the network.
    #[test]
    fn the_choice_holds_for_that_network_only() {
        let path = tmp("only");
        let net = Fake::default();
        let book = WithoutTorHere::at(&path, Box::new(net.clone()), Arc::default());
        assert!(!book.chosen_here(), "no network, no choice");
        assert!(book.choose_here(true).is_err(), "a network it can't tell is never chosen");
        *net.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:01".into());
        assert!(!book.chosen_here());
        book.choose_here(true).unwrap();
        assert!(book.chosen_here());
        *net.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:02".into());
        assert!(!book.chosen_here(), "another network uses Tor");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("02:00:00") && !text.contains("gateway"), "{text}");
        // A restart reads the same choice back.
        *net.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:01".into());
        let again = WithoutTorHere::at(&path, Box::new(net.clone()), Arc::default());
        assert!(again.chosen_here());
        assert_eq!(again.networks(), 1);
        again.choose_here(false).unwrap();
        assert!(!again.chosen_here());
        let back = WithoutTorHere::at(&path, Box::new(net), Arc::default());
        assert!(!back.chosen_here(), "Use Tor here again is kept too");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// The same network hashes differently under another salt: the book of
    /// one installation says nothing of another's.
    #[test]
    fn each_installation_hashes_with_its_own_salt() {
        let (a, b) = (tmp("salt-a"), tmp("salt-b"));
        let net = Fake(Arc::new(Mutex::new(Some("gateway-mac 02:00:00:00:00:01".into()))));
        let x = WithoutTorHere::at(&a, Box::new(net.clone()), Arc::default());
        let y = WithoutTorHere::at(&b, Box::new(net), Arc::default());
        x.choose_here(true).unwrap();
        y.choose_here(true).unwrap();
        let read = |p: &Path| serde_json::from_slice::<BookFile>(&std::fs::read(p).unwrap()).unwrap().networks;
        assert_ne!(read(&a), read(&b));
        for p in [a, b] {
            let _ = std::fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
        }
    }

    /// The system's facts, where this machine has a default route: never
    /// printed, only checked for their form.
    #[test]
    fn the_system_names_its_network_by_its_gateway() {
        if let Some(f) = SystemSense.facts() {
            assert!(f.starts_with("gateway-mac ") || f.starts_with("gateway-ip "));
        }
    }
}
