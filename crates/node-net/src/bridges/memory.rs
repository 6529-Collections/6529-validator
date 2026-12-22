//! What worked on each network, kept on this computer only:
//! `<data>/tor/ways.json`.
//!
//! A network is known by a salted hash of what the computer sees of it:
//! the default gateway's addresses (its MAC address and IPv4 address) and
//! the networks of the interface that reaches it ([`network_identity`]).
//! The salt is made here once and never leaves the file, so the hash says
//! nothing about the network to anyone who reads it elsewhere, and two
//! computers on one network keep different keys. Nothing of it is sent.
//!
//! For each network: whether Tor's relays were blocked there, and the
//! bridge line that connected, recorded only once Tor reached 100%. A
//! network remembered as blocking Tor is entered by that line first, and
//! Tor's relays are not tried there (a try shows the network that this
//! computer uses Tor) for [`BLOCKED_FOR`] from when the mark was set.
//!
//! B141: one failed try is not a block. A start during a short Tor hiccup
//! (a sentry went READY, BLOCKED, READY on 5 November from guard and
//! microdescriptor failures) failed the relays, connected by a bridge, and
//! kept plain Tor off that network for a week, for ever if the node started
//! again within each week. The mark is now set only by two sightings of a
//! block ([`Remembered::block_seen_at`]) at least [`SIGHTINGS_APART`] apart,
//! with no relays success between them, never while the relays connected
//! there within [`RELAYS_OK_FOR`], and a later bridge connection does not
//! move its date.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How long a network stays remembered as blocking Tor's relays, from when
/// the mark was set: after that, the next start tries them first again.
pub const BLOCKED_FOR: Duration = Duration::from_secs(7 * 86_400);
/// Two sightings of a block at least this far apart set the mark (B141).
pub const SIGHTINGS_APART: Duration = Duration::from_secs(30 * 60);
/// No mark while Tor's relays connected on the network this recently
/// (B141).
pub const RELAYS_OK_FOR: Duration = Duration::from_secs(30 * 86_400);
/// Networks kept, the most recent ones.
const KEEP: usize = 64;

/// What worked on one network.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remembered {
    /// The network is marked as blocking Tor's relays ([`Self::block_seen_at`]).
    #[serde(default)]
    pub relays_blocked: bool,
    /// The way that connected: `relays`, `obfs4`, `snowflake`, `webtunnel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub way: Option<String>,
    /// The bridge line that connected, for a bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    /// When it was last written, seconds since 1970.
    #[serde(default)]
    pub unix: u64,
    /// When Tor's relays last connected on this network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays_ok_unix: Option<u64>,
    /// When a try of the relays here gave up as a block does (Arti saw no
    /// connection get through, or handshakes fail) since they last
    /// connected: the first sighting, and the one that set the mark.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_seen: Vec<u64>,
    /// When the mark was set: [`BLOCKED_FOR`] runs from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_since: Option<u64>,
}

impl Remembered {
    /// Tor's relays are to be skipped on this network now: marked, less
    /// than [`BLOCKED_FOR`] ago.
    pub fn skip_relays(&self, now: SystemTime) -> bool {
        self.skip_relays_at(unix_of(now))
    }

    /// [`Self::skip_relays`] at `now`, seconds since 1970.
    pub fn skip_relays_at(&self, now: u64) -> bool {
        self.relays_blocked && self.blocked_since.is_some_and(|t| now.saturating_sub(t) < BLOCKED_FOR.as_secs())
    }

    /// Tor's relays connected here at `now`: no mark, no sighting.
    pub fn relays_connected(&mut self, now: u64) {
        self.relays_blocked = false;
        self.blocked_since = None;
        self.block_seen.clear();
        self.relays_ok_unix = Some(now);
    }

    /// A try of the relays here gave up as a block does, at `now`. The
    /// mark is set by a second sighting at least [`SIGHTINGS_APART`] after
    /// the first, never while the relays connected here within
    /// [`RELAYS_OK_FOR`]; at once on a network marked before whose week ran
    /// out, which was known to block.
    pub fn block_seen_at(&mut self, now: u64) {
        let worked_lately = self.relays_ok_unix.is_some_and(|t| now.saturating_sub(t) < RELAYS_OK_FOR.as_secs());
        let first = self.block_seen.first().copied();
        if self.relays_blocked && !worked_lately {
            self.blocked_since = Some(now);
            self.block_seen = vec![first.unwrap_or(now), now];
            return;
        }
        match first {
            None => self.block_seen = vec![now],
            Some(t) if now.saturating_sub(t) >= SIGHTINGS_APART.as_secs() => {
                self.block_seen = vec![t, now];
                if !worked_lately {
                    self.relays_blocked = true;
                    self.blocked_since = Some(now);
                }
            }
            // Too soon after the first: one sighting still.
            Some(_) => {}
        }
    }

    /// A record an older build wrote (one failed try set the mark, B141):
    /// that try as one sighting, no mark.
    fn read_by_this_build(mut self) -> Self {
        if self.relays_blocked && self.blocked_since.is_none() {
            self.relays_blocked = false;
            if self.block_seen.is_empty() {
                self.block_seen = vec![self.unix];
            }
        }
        self
    }
}

/// Seconds since 1970 of `t`.
pub fn unix_of(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    format: u32,
    salt: String,
    #[serde(default)]
    networks: BTreeMap<String, Remembered>,
}

/// The file, read and written whole, atomically.
#[derive(Debug)]
pub struct Memory {
    path: PathBuf,
}

impl Memory {
    /// The memory at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn read(&self) -> File {
        std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<File>(&b).ok())
            .filter(|f| f.format == 1 && f.salt.len() == 64)
            .unwrap_or_default()
    }

    fn write(&self, f: &File) -> std::io::Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(f).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// The key of the network whose identity is `identity`, under this
    /// file's salt (made now if there is none).
    pub fn key(&self, identity: &str) -> Option<String> {
        let mut f = self.read();
        if f.salt.is_empty() {
            let mut salt = [0u8; 32];
            getrandom::fill(&mut salt).ok()?;
            f = File { format: 1, salt: hex(&salt), networks: f.networks };
            self.write(&f).ok()?;
        }
        let mut h = Sha256::new();
        h.update(f.salt.as_bytes());
        h.update(b"\n");
        h.update(identity.as_bytes());
        Some(hex(&h.finalize()[..16]))
    }

    /// What worked on the network `key`.
    pub fn get(&self, key: &str) -> Option<Remembered> {
        self.read().networks.get(key).cloned().map(Remembered::read_by_this_build)
    }

    /// Records `r` for `key`, keeping the [`KEEP`] most recent networks.
    pub fn put(&self, key: &str, r: Remembered) {
        let mut f = self.read();
        if f.salt.is_empty() {
            return;
        }
        f.networks.insert(key.to_string(), r);
        while f.networks.len() > KEEP {
            let Some(oldest) = f.networks.iter().min_by_key(|(_, r)| r.unix).map(|(k, _)| k.clone()) else { break };
            f.networks.remove(&oldest);
        }
        if let Err(e) = self.write(&f) {
            tracing::warn!("{}: {e}", self.path.display());
        }
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What this computer sees of the network it is on now: the default
/// gateway's MAC and IPv4 addresses and the IPv4 networks of the interface
/// that reaches it (networks, not this computer's own address, which DHCP
/// changes). None when there is no default gateway, or its MAC address is
/// not known yet.
pub fn network_identity() -> Option<String> {
    let iface = netdev::get_default_interface().ok()?;
    let gw = iface.gateway.as_ref()?;
    // A gateway whose MAC address is not known yet (not in the neighbour
    // table) is an unknown network, not another one.
    if gw.mac_addr.octets().iter().all(|&b| b == 0) {
        return None;
    }
    let mut nets: Vec<String> = iface.ipv4.iter().map(|n| format!("{}/{}", n.network(), n.prefix_len())).collect();
    nets.sort();
    let mut gws: Vec<String> = gw.ipv4.iter().map(ToString::to_string).collect();
    gws.sort();
    if gws.is_empty() && nets.is_empty() {
        return None;
    }
    Some(format!("gateway-mac={};gateway={};networks={}", gw.mac_addr, gws.join(","), nets.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_is_remembered_under_a_salted_key_and_relays_come_back_after_a_week() {
        let dir = std::env::temp_dir().join(format!("ways-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let m = Memory::at(dir.join("ways.json"));
        let id = "gateway-mac=02:00:00:00:00:01;gateway=192.0.2.1;networks=192.0.2.0/24";
        let k = m.key(id).unwrap();
        assert_eq!(k.len(), 32);
        assert_eq!(m.key(id).unwrap(), k, "the same network, the same key");
        assert_ne!(m.key("gateway-mac=02:00:00:00:00:02;gateway=192.0.2.1").unwrap(), k);
        let file = std::fs::read_to_string(m.path()).unwrap();
        assert!(!file.contains("192.0.2"), "no address in the file");
        // Another computer's file salts differently.
        let other = Memory::at(dir.join("other.json"));
        assert_ne!(other.key(id).unwrap(), k);

        let now = SystemTime::now();
        let unix = now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let line = "obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0";
        let marked = Remembered {
            relays_blocked: true,
            way: Some("obfs4".into()),
            line: Some(line.into()),
            unix,
            blocked_since: Some(unix),
            ..Remembered::default()
        };
        m.put(&k, marked.clone());
        let r = m.get(&k).unwrap();
        assert_eq!(r.line.as_deref(), Some(line));
        assert!(r.skip_relays(now));
        assert!(!r.skip_relays(now + BLOCKED_FOR + Duration::from_secs(1)), "a week later, relays first again");
        assert!(m.get("0".repeat(32).as_str()).is_none());
        // B141: a mark an older build set on one failed try reads as that
        // one sighting.
        m.put(&k, Remembered { blocked_since: None, ..marked });
        let r = m.get(&k).unwrap();
        assert!(!r.relays_blocked && !r.skip_relays(now));
        assert_eq!(r.block_seen, vec![unix]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B141: one failed try is not a block. Two sightings at least 30
    /// minutes apart set the mark, never within 30 days of the relays
    /// connecting there; the week runs from the mark; a network marked
    /// before is marked again at once once its week ran out.
    #[test]
    fn a_network_is_marked_only_by_two_sightings_apart() {
        let t0 = 1_800_000_000;
        let mut r = Remembered::default();
        r.block_seen_at(t0);
        assert!(!r.relays_blocked, "one sighting");
        r.block_seen_at(t0 + 29 * 60);
        assert!(!r.relays_blocked, "too soon after the first");
        assert_eq!(r.block_seen, vec![t0]);
        r.block_seen_at(t0 + 31 * 60);
        assert!(r.relays_blocked);
        assert_eq!(r.blocked_since, Some(t0 + 31 * 60));
        let at = |s: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        assert!(r.skip_relays(at(t0 + 6 * 86_400)));
        // Its week runs from the mark, whatever connects later.
        assert!(!r.skip_relays(at(t0 + 31 * 60 + BLOCKED_FOR.as_secs())));
        // After the week: one more sighting marks it again at once.
        let later = t0 + 8 * 86_400;
        r.block_seen_at(later);
        assert_eq!(r.blocked_since, Some(later));
        // The relays connected: no mark, no sighting.
        r.relays_connected(later + 60);
        assert!(!r.relays_blocked && r.block_seen.is_empty() && r.blocked_since.is_none());
        // Within 30 days of that, sightings never mark it.
        r.block_seen_at(later + 3600);
        r.block_seen_at(later + 2 * 3600);
        r.block_seen_at(later + 5 * 86_400);
        assert!(!r.relays_blocked);
        // Past 30 days, two sightings apart do.
        let past = later + 60 + RELAYS_OK_FOR.as_secs();
        let mut r2 = Remembered { relays_ok_unix: Some(later + 60), ..Remembered::default() };
        r2.block_seen_at(past);
        r2.block_seen_at(past + 3600);
        assert!(r2.relays_blocked);
    }

    #[test]
    fn this_computer_sees_its_network() {
        // On a machine with a default route (CI's, this one's), an identity;
        // without, none. Either way no panic.
        if let Some(id) = network_identity() {
            assert!(id.starts_with("gateway-mac="), "{id}");
        }
    }
}
