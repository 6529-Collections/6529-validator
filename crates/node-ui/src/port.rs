//! This install's own port for the page and the local API (B130).
//!
//! Up to rc.8 every validator's page listened on 127.0.0.1:6529. 6529
//! Desktop asks for port 6529 first for its own window, so whichever
//! started second could not have it, and the validator gave up. A fixed,
//! known port also lets any website a holder visits tell, by timing a
//! request to 127.0.0.1:6529, that this computer runs a validator.
//!
//! So each install draws its own port at random from [`RANGE`], once,
//! keeps it in `ui/port.json`, and keeps it across restarts and upgrades.
//! The range is below Windows' ephemeral ports (49152 and up), and leaves
//! out the ports other programs commonly listen on by default ([`SKIP`]).
//! When another program holds the port, or the system does not let the
//! validator use it (Windows reserves blocks of ports, for Hyper-V and
//! WSL among others, and a bind there is refused), the page draws another,
//! up to [`TRIES`] in all, and keeps the one it gets. The app and
//! `validator` find the page only through `run/api.json`, and check it
//! with [`crate::identity`].
//!
//! A holder's own `ui.bind` is used as it is and never moved.

use node_api::{DataDir, PortError};
use std::ops::RangeInclusive;

/// The ports drawn from.
pub const RANGE: RangeInclusive<u16> = 20_000..=39_999;

/// Ports in [`RANGE`] that other programs commonly listen on by default:
/// Syncthing, Synergy and its forks, Minecraft, CockroachDB, Steam and
/// Source game servers, MongoDB, RethinkDB, Kubernetes' NodePorts (with
/// Ethereum clients' 30303 and Plex's 32400 among them), MySQL's X
/// protocol, Factorio, and a few more.
pub const SKIP: &[RangeInclusive<u16>] = &[
    20_000..=20_000,
    21_025..=21_027,
    22_000..=22_000,
    24_800..=24_800,
    25_565..=25_575,
    26_000..=26_000,
    26_257..=26_257,
    27_000..=27_050,
    28_015..=28_017,
    30_000..=32_767,
    33_060..=33_060,
    34_197..=34_197,
    37_777..=37_777,
];

/// The most ports tried at one start: the kept one, then new draws.
pub const TRIES: usize = 8;

/// `ui/port.json`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    port: u16,
}

/// Whether `port` may be drawn.
pub fn allowed(port: u16) -> bool {
    RANGE.contains(&port) && !SKIP.iter().any(|r| r.contains(&port))
}

/// The port this install kept, when `ui/port.json` holds one that may be
/// drawn.
pub fn kept(data: &DataDir) -> Option<u16> {
    let bytes = std::fs::read(data.ui_port()).ok()?;
    let k: Kept = serde_json::from_slice(&bytes).ok()?;
    allowed(k.port).then_some(k.port)
}

/// Keeps `port` in `ui/port.json`, through a temporary file.
///
/// # Errors
///
/// The data folder is not writable.
pub fn keep(data: &DataDir, port: u16) -> Result<(), PortError> {
    let bytes = serde_json::to_vec(&Kept { port }).map_err(|e| PortError::Io(e.to_string()))?;
    crate::write_private(&data.ui_port(), &bytes)
}

/// A port drawn at random from [`RANGE`], outside [`SKIP`].
pub fn draw() -> u16 {
    let span = u32::from(*RANGE.end() - *RANGE.start()) + 1;
    loop {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).expect("the operating system's random source");
        let p = *RANGE.start() + (u32::from_le_bytes(b) % span) as u16;
        if allowed(p) {
            return p;
        }
    }
}

/// The ports to try, in order: the kept one first, then distinct draws,
/// [`TRIES`] in all.
pub fn plan(kept: Option<u16>, mut draw: impl FnMut() -> u16) -> Vec<u16> {
    let mut out: Vec<u16> = kept.into_iter().collect();
    // Bounded: a draw function that keeps repeating cannot hang a start.
    for _ in 0..TRIES * 64 {
        if out.len() >= TRIES {
            break;
        }
        let p = draw();
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_stay_in_the_range_and_off_common_ports() {
        for _ in 0..2_000 {
            let p = draw();
            assert!(allowed(p), "{p}");
            assert!(p < 49_152, "below Windows' ephemeral ports: {p}");
        }
        for p in [6529, 19_999, 20_000, 22_000, 25_565, 27_017, 30_303, 32_400, 40_000, 49_152] {
            assert!(!allowed(p), "{p}");
        }
        assert!(allowed(20_001) && allowed(29_999) && allowed(32_768) && allowed(39_999));
    }

    #[test]
    fn the_kept_port_comes_first_then_distinct_draws() {
        let mut next = [21_000u16, 21_000, 21_001, 21_002, 21_003, 21_004, 21_005, 21_006, 21_007].into_iter();
        let p = plan(Some(23_456), || next.next().unwrap_or(21_000));
        assert_eq!(p, [23_456, 21_000, 21_001, 21_002, 21_003, 21_004, 21_005, 21_006]);
        assert_eq!(plan(None, draw).len(), TRIES);
        // A draw that never changes still ends.
        assert_eq!(plan(None, || 21_000), [21_000]);
    }

    #[test]
    fn the_port_is_kept_in_the_data_folder() {
        let dir = std::env::temp_dir().join(format!("node-ui-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = DataDir::new(&dir);
        assert_eq!(kept(&data), None);
        keep(&data, 24_242).unwrap();
        assert_eq!(kept(&data), Some(24_242));
        assert_eq!(std::fs::read_to_string(data.ui_port()).unwrap(), "{\"port\":24242}");
        // A port that may not be drawn (the old 6529, written by hand) is
        // not taken as this install's.
        std::fs::write(data.ui_port(), "{\"port\":6529}").unwrap();
        assert_eq!(kept(&data), None);
        std::fs::write(data.ui_port(), "not json").unwrap();
        assert_eq!(kept(&data), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
