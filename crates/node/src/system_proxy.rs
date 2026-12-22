//! This computer's own proxy, for the status (`TorView::system_proxy`): the
//! one the app reads for the person signed in to Windows while it keeps
//! sending it (the service runs as its own account and can't read theirs),
//! else the one this program reads itself (`node_api::proxy::detect_here`),
//! read again each minute off the status's path. The node never uses it by
//! itself: Tor goes through a proxy only once the holder chooses one
//! (`[tor] proxy`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The app's word holds this long without another.
pub const APP_FOR: Duration = Duration::from_secs(600);
/// This program reads the computer's setting again after this long.
pub const HERE_EVERY: Duration = Duration::from_secs(60);

type Detect = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// [`crate::node::Shared::system_proxy`].
pub struct SystemProxy {
    seen: Arc<Mutex<Seen>>,
    reading: Arc<AtomicBool>,
    detect: Detect,
    /// How long the app's word stands ([`APP_FOR`]; tests shorten it).
    app_for: Duration,
}

#[derive(Default)]
struct Seen {
    /// The app's last word, and when.
    app: Option<(Option<String>, Instant)>,
    /// This program's last reading, and when.
    here: Option<(Option<String>, Instant)>,
}

impl Default for SystemProxy {
    fn default() -> Self {
        SystemProxy::with_detect(Arc::new(node_api::proxy::detect_here))
    }
}

impl std::fmt::Debug for SystemProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemProxy").finish_non_exhaustive()
    }
}

impl SystemProxy {
    /// One that reads the computer's setting with `detect` (tests).
    pub fn with_detect(detect: Detect) -> Self {
        SystemProxy { seen: Arc::default(), reading: Arc::default(), detect, app_for: APP_FOR }
    }

    /// The app's word: Windows' `ProxyServer` for the person signed in,
    /// while their proxy is on (`None` while it is off).
    pub fn from_app(&self, proxy_server: Option<&str>) {
        let proxy = proxy_server.and_then(node_api::proxy::from_windows);
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).app = Some((proxy, Instant::now()));
    }

    /// The proxy now, as Tor would use it. A reading this program owes is
    /// made on a thread of its own; until it ends, the last one stands.
    pub fn current(&self) -> Option<String> {
        let now = Instant::now();
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((p, at)) = &seen.app {
            if now.duration_since(*at) < self.app_for {
                return p.clone();
            }
        }
        let due = seen.here.as_ref().is_none_or(|(_, at)| now.duration_since(*at) >= HERE_EVERY);
        let here = seen.here.as_ref().and_then(|(p, _)| p.clone());
        drop(seen);
        if due && !self.reading.swap(true, Ordering::SeqCst) {
            let (seen, reading, detect) = (self.seen.clone(), self.reading.clone(), self.detect.clone());
            let spawned = std::thread::Builder::new().name("system-proxy".into()).spawn(move || {
                let p = detect();
                seen.lock().unwrap_or_else(|e| e.into_inner()).here = Some((p, Instant::now()));
                reading.store(false, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.reading.store(false, Ordering::SeqCst);
            }
        }
        here
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settle(p: &SystemProxy) {
        for _ in 0..200 {
            if !p.reading.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// This program's own reading first; the app's word over it while it
    /// keeps coming, its "no proxy" included.
    #[test]
    fn the_apps_word_stands_over_this_programs_reading() {
        let p = SystemProxy::with_detect(Arc::new(|| Some("socks5://127.0.0.1:7891".to_string())));
        assert_eq!(p.current(), None, "the first reading is made off the status's path");
        settle(&p);
        assert_eq!(p.current().as_deref(), Some("socks5://127.0.0.1:7891"));
        p.from_app(Some("127.0.0.1:7890"));
        assert_eq!(p.current().as_deref(), Some("http://127.0.0.1:7890"));
        p.from_app(None);
        assert_eq!(p.current(), None);
        p.from_app(Some("proxy.corp.example:8080"));
        assert_eq!(p.current(), None, "a host name Tor can't use");
        // The app's word lapses. Not by setting its time back: on Windows an
        // Instant counts from boot, and a CI machine up for less than
        // APP_FOR can't go back that far.
        p.from_app(Some("127.0.0.1:1"));
        let mut p = p;
        p.app_for = Duration::ZERO;
        assert_eq!(p.current().as_deref(), Some("socks5://127.0.0.1:7891"));
    }
}
