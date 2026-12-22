//! A made-up log in the pattern of an office validator's: about 5,400
//! lines over 8 hours, in the words today's validator writes. Arti's guard
//! warning comes every 45 s while the office network blocks some relays,
//! among the validator's own lines. The service runs twice, with a restart
//! between. The validator warns of its own a few times: once that Tor
//! needed the relays, twice that no Ethereum server answered, and six times
//! that a peer's history request failed, taking turns with the guard
//! warning. Nothing in it names anyone or any place: Arti scrubs its
//! guards, the peer IDs are made up, and the peers' addresses are in the
//! documentation range 192.0.2.0/24.
//!
//! [`serves`] shows the Log screen over it for screenshots.

use super::*;

/// The guard warning's words before its duration, as Arti 0.47 writes them
/// (tor-guardmgr `guard.rs`).
pub const GUARD: &str = "Could not connect to guard [scrubbed]. Retrying in ";

/// The durations Arti writes after [`GUARD`]: `humantime` of the time
/// left until the retry.
const RETRIES: [&str; 4] =
    ["29s 999ms 990us 600ns", "29s 999ms 991us 300ns", "59s 999ms 989us 900ns", "1m 59s 999ms 990us 100ns"];

/// The validator's alert when no Ethereum server answers, as node::alerts
/// writes it.
pub const ALERT: &str =
    "alert AL2 DATA_SOURCE: the data source does not answer: no Ethereum server answered through Tor";

/// How long the log covers.
pub const SPAN_MS: u64 = 8 * 3_600_000;

/// When, after the log's start, the service restarts.
pub const RESTART_MS: u64 = 3 * 3_600_000 + 10 * 60_000;

/// When, after the log's start, the second run starts.
pub const SECOND_RUN_MS: u64 = RESTART_MS + 30_000;

/// When the six failed history requests start, after the log's start: one
/// every 4 minutes, with the guard warning between them.
pub const SYNC_MS: u64 = 5 * 3_600_000;

/// The fixture's three files.
pub struct Office {
    /// `validator.old.log`: the lines before the restart.
    pub old: String,
    /// `validator.log`: the restart and after.
    pub current: String,
    /// `service.log`.
    pub service: String,
}

/// A made-up peer ID, `12D3KooW` and 44 more letters and digits.
fn peer_id(n: u64) -> String {
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut x = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let tail: String = (0..44)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            B58[(x % 58) as usize] as char
        })
        .collect();
    format!("12D3KooW{tail}")
}

/// The fixture, its last line at about `end_ms`.
pub fn office(end_ms: u64) -> Office {
    let start = (end_ms - SPAN_MS) / 1000 * 1000;
    let restart = start + RESTART_MS;
    let mut events: Vec<(u64, String)> = Vec::new();
    // service.log's lines, written in time order as the wrapper writes them.
    let mut service: Vec<(u64, String)> = Vec::new();
    let mut put = |at: u64, level: &str, target: &str, words: &str| {
        events.push((at, format!("{} {level:>5} {target}: {words}", ts(at))));
    };
    for (n, (from, pid)) in [(start, 4100), (start + SECOND_RUN_MS, 5120)].into_iter().enumerate() {
        service.push((from, format!("started validator run (pid {pid})")));
        put(from + 307, "INFO", "validator::run", "starting the 6529 validator release=\"0.1.0-rc.15\" rule=\"tdh-v1.4\" network=6529-validator-1 mode=Home data=C:\\ProgramData\\6529-validator config=C:\\ProgramData\\6529-validator\\config.toml");
        put(from + 309, "INFO", "validator::run", "configuration tor=true tor_ethereum=true tor_fetches=true execution=publicnode, drpc, blast, flashbots beacon=publicnode-beacon, lodestar own_node=false history=Network ui=true");
        put(
            from + 336,
            "INFO",
            "tor_memquota::mtracker",
            "Memory quota tracking initialised max=8.00 GiB low_water=6.00 GiB",
        );
        put(from + 2_632, "INFO", "validator::run", "the local UI and API are up address=127.0.0.1:27183");
        put(from + 2_633, "INFO", "validator::run", "the validator is running; Ctrl-C stops it chain=6529-validator-1");
        if n == 0 {
            // Before the first guard answers: Arti's circuits time out, and
            // the validator takes Tor's relays.
            for k in 0..3 {
                put(from + 20_000 + k * 9_000, "WARN", "tor_circmgr::mgr", "All tunnel attempts failed due to timeout");
            }
            put(from + 60_000, "WARN", "node_net::connect", "Tor could not connect (no connection within the time allowed); using the configured relays, which see this machine's IP address");
        }
        put(from + 61_500, "INFO", "tor_guardmgr::guard", "We have found that guard [scrubbed] is usable.");
        put(from + 62_000, "INFO", "node_net::connect", "Tor is connected, by Tor's relays");
    }
    put(restart, "INFO", "validator::run", "stopping (Ctrl-Break)");
    put(restart + 1_200, "INFO", "validator::run", "stopped");
    service.push((restart + 2_000, "stopped by the service manager".to_string()));
    // Six history requests that failed, four minutes apart, to different
    // peers; and pings that failed, which the validator logs as routine.
    for k in 0..6u64 {
        let at = start + SYNC_MS + k * 240_000;
        put(
            at,
            "WARN",
            "node_net::network",
            &format!("sync server failed: the peer closed the stream peer={} protocol=/6529/history/1", peer_id(k)),
        );
        put(
            at + 90_000,
            "INFO",
            "p2p::host",
            &format!(
                "3 pings in a row failed on a connection to this peer (timeout); closing it peer={}",
                peer_id(k + 10)
            ),
        );
    }
    // No Ethereum server answered, twice.
    for at in [start + SYNC_MS + 3_000_000, start + 7 * 3_600_000] {
        put(at, "WARN", "node::alerts", ALERT);
        put(at + 400_000, "INFO", "node::driver", "the data source answers again");
    }
    // Arti's guard warning every 45 s, from the first minute and a half
    // on, but around the restart.
    let mut at = start + 90_000;
    let mut n = 0;
    while at < start + SPAN_MS {
        if !(restart - 30_000..restart + 95_000).contains(&at) {
            put(at, "WARN", "tor_guardmgr::guard", &format!("{GUARD}{}.", RETRIES[n % RETRIES.len()]));
            n += 1;
        }
        at += 45_000;
    }
    // The validator's routine lines, one every 6 s or so.
    let mut at = start + 5_000;
    let mut k = 0u64;
    while at < start + SPAN_MS {
        if !(restart - 2_000..restart + 34_000).contains(&at) {
            let cycle = 20_765 + k / 2_400;
            let words = match k % 10 {
                0 | 5 => (
                    "node::driver",
                    format!(
                        "history: waiting for two peers to serve the history of a STRONG cycle ({} connected)",
                        1 + k % 2
                    ),
                ),
                1 => ("node::inbound", format!("grant 0x9c1d…{:03x} taken from a peer", k % 4096)),
                2 => ("p2p::host", format!("a peer connected peer=/ip4/192.0.2.{}/tcp/4001", 10 + k % 200)),
                3 => ("node::driver", format!("cycle {cycle}: waiting for the day's votes (2 of 3 seen)")),
                4 => ("node_net::network", "onion: the address answers again".to_string()),
                6 => ("tor_guardmgr::guard", "We have found that guard [scrubbed] is usable.".to_string()),
                7 => ("node::inbound", format!("vote for cycle {cycle} taken from a peer")),
                8 => (
                    "validator::update",
                    "release list 12: 0.1.0-rc.15 is the newest release for this build".to_string(),
                ),
                _ => ("tor_dirmgr", "Marked consensus usable.".to_string()),
            };
            put(at, "INFO", words.0, &words.1);
        }
        k += 1;
        at += 5_400 + (k * 7_919) % 1_300;
    }
    events.sort_by_key(|e| e.0);
    let (mut old, mut current) = (String::new(), String::new());
    for (at, line) in events {
        let into = if at < restart { &mut old } else { &mut current };
        into.push_str(&line);
        into.push('\n');
    }
    service.sort_by_key(|e| e.0);
    let service = service.iter().map(|(at, words)| format!("unix {} {words}\n", at / 1000)).collect();
    Office { old, current, service }
}

/// `2026-11-09T14:02:10.417123Z`, as tracing writes a time.
fn ts(ms: u64) -> String {
    format!("{}{:03}Z", &utc_ms(ms)[..23], (ms * 7) % 1000)
}

/// The fixture, written to a fresh folder.
pub fn write(dir: &Path, end_ms: u64) {
    let o = office(end_ms);
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(OLD_LOG_FILE), o.old).unwrap();
    std::fs::write(dir.join(LOG_FILE), o.current).unwrap();
    std::fs::write(dir.join(SERVICE_LOG_FILE), o.service).unwrap();
}

/// The states [`serves`] draws, as `?shot=<name>` and the script it runs
/// after the screen's first lines come.
pub const SHOTS: &[(&str, &str)] = &[
    ("important", ""),
    // Warnings, with the six failed history requests' row open.
    (
        "opened",
        "document.querySelector('[data-level=warnings]').click(); \
         [...document.querySelectorAll('.log-row.is-folded')].find((r) => r.textContent.includes('sync server')).querySelector('.log-n').click();",
    ),
    // Choose times, from nine hours ago: before the log starts.
    (
        "range",
        "document.querySelector('[data-when=times]').click(); const d = new Date(Date.now() - 9 * 3600000); \
         const two = (n) => String(n).padStart(2, '0'); \
         document.getElementById('log-from-day').value = d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate()); \
         document.getElementById('log-from-time').value = two(d.getHours()) + ':' + two(d.getMinutes()); \
         document.getElementById('log-from-time').dispatchEvent(new Event('change'));",
    ),
    ("warnings", "document.querySelector('[data-level=warnings]').click();"),
    ("warnings-tor", "document.querySelector('[data-level=warnings]').click(); document.querySelector('[data-part=tor]').click();"),
    // For `--dump-dom`: what Copy this range asks the app for with the
    // failed history requests' row open, and the copy's lines from that
    // row, in `<pre id="result">`.
    (
        "copied",
        "document.querySelector('[data-level=warnings]').click(); \
         [...document.querySelectorAll('.log-row.is-folded')].find((r) => r.textContent.includes('sync server')).querySelector('.log-n').click(); \
         const f = window.fetch; let asked = ''; window.fetch = (u, o) => { asked = String(u); return f(u, o); }; \
         document.getElementById('log-copy-range').click(); \
         setTimeout(async () => { const t = await (await f(asked)).text(); const p = document.createElement('pre'); p.id = 'result'; \
         p.textContent = asked.split('&').filter((x) => x.startsWith('open=')).join('') + '\\n' + t.split('\\n').filter((l) => l.includes('sync server')).length + ' sync lines'; \
         document.body.append(p); }, 300);",
    ),
    // For `--dump-dom`: what selecting three rows that hold a peer's
    // address copies, in `<pre id="result">`: the lines fold into one row,
    // opened, and the selection takes it and its first two lines.
    (
        "select",
        "document.querySelector('[data-level=all]').click(); const s = document.getElementById('log-search'); \
         s.value = 'a peer connected'; s.dispatchEvent(new Event('input')); setTimeout(() => { \
         document.querySelector('.log-row.is-folded .log-n').click(); \
         const rows = document.querySelectorAll('#log-list .log-row'), r = document.createRange(); \
         r.setStartBefore(rows[0]); r.setEndAfter(rows[2]); getSelection().removeAllRanges(); getSelection().addRange(r); \
         const dt = new DataTransfer(); \
         document.getElementById('log-list').dispatchEvent(new ClipboardEvent('copy', { clipboardData: dt, bubbles: true, cancelable: true })); \
         const p = document.createElement('pre'); p.id = 'result'; p.textContent = dt.getData('text/plain'); document.body.append(p); }, 400);",
    ),
];

/// Serves the Log screen over the office fixture, ending now, at
/// `$LOGVIEW_SERVE` (`127.0.0.1:<port>`), for headless Chrome to draw:
/// `/?shot=<name>` ([`SHOTS`]), with `&down=1` while the validator's page
/// doesn't answer (the bar's tabs then say why), the screen's fonts, and
/// its `/log/…` answers ([`answer`]). `/quit` stops it; so does `$LOGVIEW_SERVE_SECS`
/// (600 by default) passing.
#[test]
#[ignore = "serves the Log screen for screenshots"]
fn serves() {
    use std::io::{Read as _, Write as _};
    let Ok(at) = std::env::var("LOGVIEW_SERVE") else { return };
    let secs: u64 = std::env::var("LOGVIEW_SERVE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(600);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let dir = std::env::temp_dir().join(format!("logview-serves-{}", std::process::id()));
    write(&dir, now);
    let listener = std::net::TcpListener::bind(&at).unwrap();
    listener.set_nonblocking(true).unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    // The second run's, as the app words it from run/progress.json.
    let ran = crate::progress::elapsed_words(now - (now - SPAN_MS) / 1000 * 1000 - SECOND_RUN_MS);
    let running = format!("Running for {ran}. Tor is connected; 1 peer of the 2 the history needs.");
    // The summary of the screen last asked for: with `down`, as the app says
    // it while the service is stopped (state::tray_state), never "Running"
    // beside a bar that says Stopped.
    let mut summary = running.clone();
    let logs = r"C:\ProgramData\6529-validator\logs";
    while std::time::Instant::now() < until {
        let Ok((mut conn, _)) = listener.accept() else {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        };
        conn.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 8192];
        let n = conn.read(&mut buf).unwrap_or(0);
        let head = String::from_utf8_lossy(&buf[..n]);
        let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let (status, mime, body): (&str, &str, Vec<u8>) = if path == "/quit" {
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            break;
        } else if path == "/" {
            let down = pairs(query).any(|(k, _)| k == "down");
            summary = if down { crate::logview::sentence("The validator service is stopped") } else { running.clone() };
            let shot = pairs(query).find(|(k, _)| *k == "shot").map(|(_, v)| v).unwrap_or_default();
            let then = SHOTS.iter().find(|(s, _)| *s == shot).map_or("", |(_, js)| *js);
            // The state's clicks, once the first lines are on the screen.
            let stub = format!(
                "<script>window.addEventListener('load', () => {{ const go = () => document.querySelector('#log-list .log-row') ? setTimeout(() => {{ {then} }}, 50) : setTimeout(go, 50); go(); }});</script><script>"
            );
            let ctx = crate::pages::with_sample_bar(crate::pages::Ctx {
                page_down: down.then_some(crate::pages::Screen::Stopped),
                ..crate::pages::Ctx::new(crate::pages::Os::Windows, logs.to_string())
            });
            ("200 OK", "text/html; charset=utf-8", page(logs, &ctx).replacen("<script>", &stub, 1).into_bytes())
        } else if let Some((mime, bytes)) = crate::pages::asset(path).or_else(|| asset(path)) {
            ("200 OK", mime, bytes.to_vec())
        } else if let Some((mime, text)) = answer(path, query, &dir, &summary) {
            ("200 OK", mime, text.into_bytes())
        } else {
            ("404 Not Found", "text/plain", b"not found".to_vec())
        };
        let _ = conn.write_all(
            format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", body.len())
                .as_bytes(),
        );
        let _ = conn.write_all(&body);
    }
    let _ = std::fs::remove_dir_all(dir);
}
