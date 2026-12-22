//! Who may do what on the local page (ARCHITECTURE.md §7.2, P53 §14's
//! scopes, locally).
//!
//! - **WATCH** (reads): open on a loopback bind, since only this machine
//!   (and the operator's own SSH tunnel) reaches it and the Host check stops
//!   DNS rebinding; on a LAN bind, a session only.
//! - **ADMIN** (control commands): a session with its CSRF token in the
//!   `X-CSRF-Token` header and an `Origin` equal to the page's own, or the
//!   CLI's bearer token from `run/api.json`.
//!
//! A session starts from a one-time login link (`/login?token=...`) that
//! `validator run` opens or prints. The link works once, for 24 hours.
//! There is no lockout: a token is 256 random bits, so guessing is hopeless,
//! and a lockout only let any web page shut the holder out with five
//! cross-site `GET /login?token=x` (security review, Low). The route ignores
//! cross-site requests instead (`Sec-Fetch-Site`, `routes::login`). Sessions
//! live in memory: a restart asks for a new link.
//!
//! A session knows whether the 6529 Validator app's window opened it: the
//! app sends its token in the `X-Validator-Login` header, which no web page
//! can add to a navigation (`routes::login`). The page reads it from
//! `GET /api/v1/session` (`app`) and offers the browser's wallet through the
//! browser instead of looking for one in the window, which has none.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a login link stays usable.
pub const LOGIN_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a session lives without use.
pub const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_SESSIONS: usize = 64;
const MAX_LOGINS: usize = 16;

/// 32 random bytes as 64 hex digits.
///
/// # Panics
///
/// When the operating system has no randomness to give, which no supported
/// platform lacks; a page guarded by a guessable token would be worse.
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("the operating system's random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Equality in time independent of where two strings first differ.
pub fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug)]
struct Session {
    csrf: String,
    expires: Instant,
    /// Opened by the app's window (the login header), not by a link.
    app: bool,
    /// The app's own release, as its window sent it with the login
    /// ([`Auth::note_app_release`]; rc.10: the top bar names it when the
    /// service runs another).
    app_release: Option<String>,
}

/// A live session, as a request finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Live {
    /// Its CSRF token for `X-CSRF-Token`.
    pub csrf: String,
    /// The app's window opened it.
    pub app: bool,
}

/// How long a link for another browser on this computer stays usable
/// (B131: the Authorize step's Copy). It is made on the press, or just
/// before it in the app's window, and pasted at once.
pub const LOCAL_LOGIN_TTL: Duration = Duration::from_secs(5 * 60);

/// How long a link for another device on the home network stays usable
/// (0.30: the page's QR code and link for a phone). It is made on the press
/// and scanned at once, and a picture of the screen holds it no longer.
pub const NETWORK_LOGIN_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug)]
struct Login {
    token: String,
    expires: Instant,
    /// Usable only from this computer ([`Auth::mint_local`]).
    local: bool,
}

#[derive(Debug, Default)]
struct State {
    logins: Vec<Login>,
    sessions: HashMap<String, Session>,
}

/// What a login link gave.
#[derive(Debug, PartialEq, Eq)]
pub enum Redeem {
    /// A new session: its id for the cookie.
    Session(String),
    /// Wrong, used or expired.
    Refused,
}

/// The server's tokens and sessions.
#[derive(Debug)]
pub struct Auth {
    admin: String,
    state: Mutex<State>,
}

impl Auth {
    /// New, with a fresh admin token.
    pub fn new() -> Self {
        Auth { admin: random_token(), state: Mutex::new(State::default()) }
    }

    /// The CLI's bearer token (`run/api.json`).
    pub fn admin_token(&self) -> &str {
        &self.admin
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A new one-time login token.
    pub fn mint_login(&self, now: Instant) -> String {
        self.mint(now, LOGIN_TTL, false)
    }

    /// A new one-time login token for another browser on this computer:
    /// usable for [`LOCAL_LOGIN_TTL`], and only from this computer (B131).
    pub fn mint_local(&self, now: Instant) -> String {
        self.mint(now, LOCAL_LOGIN_TTL, true)
    }

    /// A new one-time login token for another device on the home network:
    /// usable for [`NETWORK_LOGIN_TTL`], from any address the page answers
    /// (`crate::host_allowed` and Access decide those, as for any link).
    pub fn mint_network(&self, now: Instant) -> String {
        self.mint(now, NETWORK_LOGIN_TTL, false)
    }

    fn mint(&self, now: Instant, ttl: Duration, local: bool) -> String {
        let t = random_token();
        let mut s = self.lock();
        s.logins.retain(|l| l.expires > now);
        if s.logins.len() >= MAX_LOGINS {
            s.logins.remove(0);
        }
        s.logins.push(Login { token: t.clone(), expires: now + ttl, local });
        t
    }

    /// Uses a login token from a link: a session on success, at most once
    /// per token.
    pub fn redeem(&self, token: &str, now: Instant) -> Redeem {
        self.redeem_as(token, now, false)
    }

    /// Uses a login token: a session on success, at most once per token.
    /// `app`: the app's window sent it in its login header.
    pub fn redeem_as(&self, token: &str, now: Instant, app: bool) -> Redeem {
        self.redeem_from(token, now, app, true)
    }

    /// [`Self::redeem_as`], for a request from this computer or not
    /// (`here`): a token from [`Self::mint_local`] is refused from another,
    /// and stays usable.
    pub fn redeem_from(&self, token: &str, now: Instant, app: bool, here: bool) -> Redeem {
        let mut s = self.lock();
        s.logins.retain(|l| l.expires > now);
        let hit = s.logins.iter().position(|l| same(&l.token, token) && (here || !l.local));
        let Some(i) = hit else {
            return Redeem::Refused;
        };
        s.logins.remove(i);
        s.sessions.retain(|_, v| v.expires > now);
        if s.sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = s.sessions.iter().min_by_key(|(_, v)| v.expires).map(|(k, _)| k.clone()) {
                s.sessions.remove(&oldest);
            }
        }
        let id = random_token();
        s.sessions
            .insert(id.clone(), Session { csrf: random_token(), expires: now + SESSION_TTL, app, app_release: None });
        Redeem::Session(id)
    }

    /// The session if `id` is a live one (and extends it).
    pub fn session(&self, id: &str, now: Instant) -> Option<Live> {
        let mut s = self.lock();
        let key = s.sessions.keys().find(|k| same(k, id)).cloned()?;
        let live = s.sessions.get_mut(&key)?;
        if live.expires <= now {
            s.sessions.remove(&key);
            return None;
        }
        live.expires = now + SESSION_TTL;
        Some(Live { csrf: live.csrf.clone(), app: live.app })
    }

    /// Keeps the app's release with the session its window just opened
    /// (rc.10): only an app's session, and only a release's own word
    /// ([`release_word`]); anything else is dropped.
    pub fn note_app_release(&self, id: &str, release: &str) {
        let Some(word) = release_word(release) else { return };
        let mut s = self.lock();
        if let Some(live) = s.sessions.iter_mut().find(|(k, _)| same(k, id)).map(|(_, v)| v) {
            if live.app {
                live.app_release = Some(word.to_string());
            }
        }
    }

    /// The app's release its window sent, for session `id`.
    pub fn app_release(&self, id: &str) -> Option<String> {
        let s = self.lock();
        s.sessions.iter().find(|(k, _)| same(k, id)).and_then(|(_, v)| v.app_release.clone())
    }

    /// Ends a session.
    pub fn logout(&self, id: &str) {
        let mut s = self.lock();
        if let Some(key) = s.sessions.keys().find(|k| same(k, id)).cloned() {
            s.sessions.remove(&key);
        }
    }

    /// Whether `header` (the `Authorization` value) carries the admin token.
    pub fn bearer_ok(&self, header: Option<&str>) -> bool {
        header.and_then(|h| h.strip_prefix("Bearer ")).is_some_and(|t| same(t.trim(), &self.admin))
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self::new()
    }
}

/// A release's word as the app sends it (`0.1.0-rc.10`, `0.1.1`): 1 to 40
/// letters, digits, `.`, `-` or `+`, trimmed; anything else is not shown.
pub fn release_word(v: &str) -> Option<&str> {
    let v = v.trim();
    let ok = !v.is_empty()
        && v.len() <= 40
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    ok.then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_hex() {
        let a = random_token();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, random_token());
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
    }

    #[test]
    fn a_login_link_works_once() {
        let auth = Auth::new();
        let now = Instant::now();
        let t = auth.mint_login(now);
        let Redeem::Session(id) = auth.redeem(&t, now) else { panic!("first use") };
        assert_eq!(auth.redeem(&t, now), Redeem::Refused, "second use");
        let live = auth.session(&id, now).unwrap();
        assert_eq!(live.csrf.len(), 64);
        assert!(!live.app, "a link opens a browser's session");
        assert_eq!(auth.session(&id, now), Some(live));
        assert_eq!(auth.session("nope", now), None);
        auth.logout(&id);
        assert_eq!(auth.session(&id, now), None);
    }

    #[test]
    fn the_apps_login_marks_its_session() {
        let auth = Auth::new();
        let now = Instant::now();
        let Redeem::Session(app) = auth.redeem_as(&auth.mint_login(now), now, true) else { panic!("the app's") };
        let Redeem::Session(link) = auth.redeem(&auth.mint_login(now), now) else { panic!("a link's") };
        assert!(auth.session(&app, now).unwrap().app);
        assert!(!auth.session(&link, now).unwrap().app);
        // a used token stays used, whoever sends it
        let t = auth.mint_login(now);
        assert!(matches!(auth.redeem(&t, now), Redeem::Session(_)));
        assert_eq!(auth.redeem_as(&t, now, true), Redeem::Refused);
    }

    /// rc.10: the app's release stays with its window's session; a
    /// browser's session never takes one, and only a release's word counts.
    #[test]
    fn the_apps_release_stays_with_its_session() {
        let auth = Auth::new();
        let now = Instant::now();
        let Redeem::Session(app) = auth.redeem_as(&auth.mint_login(now), now, true) else { panic!("the app's") };
        let Redeem::Session(link) = auth.redeem(&auth.mint_login(now), now) else { panic!("a link's") };
        assert_eq!(auth.app_release(&app), None);
        auth.note_app_release(&app, " 0.1.0-rc.10 ");
        auth.note_app_release(&link, "0.1.0-rc.10");
        assert_eq!(auth.app_release(&app).as_deref(), Some("0.1.0-rc.10"));
        assert_eq!(auth.app_release(&link), None, "a browser's session");
        auth.note_app_release(&app, "<b>9</b>");
        assert_eq!(auth.app_release(&app).as_deref(), Some("0.1.0-rc.10"), "not a release's word: kept as it was");
        assert_eq!(release_word("0.1.1+build.7"), Some("0.1.1+build.7"));
        assert_eq!(release_word(""), None);
        assert_eq!(release_word(&"9".repeat(41)), None);
        assert_eq!(release_word("0.1.0 rc"), None);
        auth.logout(&app);
        assert_eq!(auth.app_release(&app), None);
    }

    /// B131: the Authorize step's Copy is a link for this computer only,
    /// for five minutes, once.
    #[test]
    fn a_link_for_this_computer_works_once_here_for_five_minutes() {
        let auth = Auth::new();
        let now = Instant::now();
        let t = auth.mint_local(now);
        assert_eq!(auth.redeem_from(&t, now, false, false), Redeem::Refused, "not from another computer");
        assert!(matches!(auth.redeem_from(&t, now, false, true), Redeem::Session(_)), "still usable here");
        assert_eq!(auth.redeem_from(&t, now, false, true), Redeem::Refused, "once");
        let t = auth.mint_local(now);
        assert_eq!(auth.redeem_from(&t, now + LOCAL_LOGIN_TTL + Duration::from_secs(1), false, true), Redeem::Refused);
        // the CLI's links keep their day, from anywhere
        let t = auth.mint_login(now);
        assert!(matches!(auth.redeem_from(&t, now + LOCAL_LOGIN_TTL * 2, false, false), Redeem::Session(_)));
    }

    /// 0.30: the page's link for another device works once, from another
    /// address (a phone on the home network), for five minutes; a link for
    /// this computer is still refused from there.
    #[test]
    fn a_link_for_another_device_works_once_from_elsewhere_for_five_minutes() {
        let auth = Auth::new();
        let now = Instant::now();
        let t = auth.mint_network(now);
        assert!(matches!(auth.redeem_from(&t, now, false, false), Redeem::Session(_)), "from another device");
        assert_eq!(auth.redeem_from(&t, now, false, false), Redeem::Refused, "once");
        assert_eq!(auth.redeem_from(&t, now, false, true), Redeem::Refused, "once, here too");
        let t = auth.mint_network(now);
        let last = now + NETWORK_LOGIN_TTL - Duration::from_secs(1);
        assert!(matches!(auth.redeem_from(&t, last, false, false), Redeem::Session(_)), "within its 5 minutes");
        let t = auth.mint_network(now);
        assert_eq!(auth.redeem_from(&t, now + NETWORK_LOGIN_TTL, false, false), Redeem::Refused, "not after");
        assert_eq!(NETWORK_LOGIN_TTL, Duration::from_secs(300));
        // this computer's link, made beside it, is still refused from there
        let local = auth.mint_local(now);
        assert_eq!(auth.redeem_from(&local, now, false, false), Redeem::Refused, "not from another device");
        assert!(matches!(auth.redeem_from(&local, now, false, true), Redeem::Session(_)));
    }

    #[test]
    fn links_and_sessions_expire() {
        let auth = Auth::new();
        let now = Instant::now();
        let t = auth.mint_login(now);
        assert_eq!(auth.redeem(&t, now + LOGIN_TTL + Duration::from_secs(1)), Redeem::Refused);
        let t = auth.mint_login(now);
        let Redeem::Session(id) = auth.redeem(&t, now) else { panic!() };
        assert_eq!(auth.session(&id, now + SESSION_TTL + Duration::from_secs(1)), None);
    }

    /// The security review's proof of concept (Low, "Login lockout"): five
    /// wrong tries from any page used to shut the holder out for ten
    /// minutes. Wrong tries now cost nothing; the right link still works.
    #[test]
    fn wrong_tries_never_lock_the_holder_out() {
        let auth = Auth::new();
        let now = Instant::now();
        let good = auth.mint_login(now);
        for _ in 0..100 {
            assert_eq!(auth.redeem("x", now), Redeem::Refused);
        }
        assert!(matches!(auth.redeem(&good, now), Redeem::Session(_)), "the holder's link still works");
    }

    #[test]
    fn the_bearer_token() {
        let auth = Auth::new();
        let h = format!("Bearer {}", auth.admin_token());
        assert!(auth.bearer_ok(Some(&h)));
        assert!(!auth.bearer_ok(Some("Bearer nope")));
        assert!(!auth.bearer_ok(Some(auth.admin_token())));
        assert!(!auth.bearer_ok(None));
    }
}
