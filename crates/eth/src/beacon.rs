//! A client for the beacon node REST API's light-client routes, which
//! `lightclient` consumes, the two routes the checkpoint check reads, and
//! the head the clock reads:
//!
//! | Route | Use |
//! | --- | --- |
//! | `/eth/v1/beacon/light_client/bootstrap/{root}` | The bootstrap at the trusted checkpoint |
//! | `/eth/v1/beacon/light_client/updates?start_period&count` | One best update per sync-committee period |
//! | `/eth/v1/beacon/light_client/finality_update` | The latest finalized header |
//! | `/eth/v1/beacon/light_client/optimistic_update` | Fetched on request only: the anchor follows finality alone |
//! | `/eth/v1/beacon/headers/{root}` | Whether a server holds the checkpoint as canonical and finalized |
//! | `/eth/v1/beacon/headers/head` | The head slot, a time reference for the clock, checked against the verified finalized slot |
//! | `/eth/v1/beacon/genesis` | The genesis validators root, against the built-in one |
//!
//! Answers are returned as the raw JSON text; `lightclient::json` decodes
//! them strictly, and `lightclient` verifies them. A beacon server, like an
//! execution server, can withhold data but not forge it.

use crate::error::{Error, Result};
use crate::mix::{weighted_order, Rng};
use crate::transport::Transport;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The largest beacon answer read, after content decoding: 128
/// light-client updates, the most one request asks for, are about 4 to
/// 7 MB (each carries a sync committee of 512 public keys).
pub const MAX_BEACON_BODY: u64 = 16 * 1024 * 1024;

/// The largest answer of the small routes (`headers/{root}`, `genesis`),
/// a few hundred bytes when honest.
pub const MAX_SMALL_BEACON_BODY: u64 = 1024 * 1024;

/// One beacon API server.
#[derive(Debug, Clone, PartialEq)]
pub struct BeaconEndpoint {
    /// A short name for logs and errors.
    pub name: String,
    /// The base URL, without a trailing slash.
    pub url: String,
    /// The least time between two requests.
    pub min_interval: Duration,
    /// The timeout of one request.
    pub timeout: Duration,
    /// Asked before the mix: the operator's own node.
    pub primary: bool,
}

impl BeaconEndpoint {
    /// A server with defaults: at most five requests a second, a 60-second
    /// timeout, in the mix.
    #[must_use]
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        BeaconEndpoint {
            name: name.into(),
            url: url.into().trim_end_matches('/').to_string(),
            min_interval: Duration::from_millis(200),
            timeout: Duration::from_secs(60),
            primary: false,
        }
    }

    /// Asks this server before the mix ([`BeaconEndpoint::primary`]).
    #[must_use]
    pub fn as_primary(mut self) -> Self {
        self.primary = true;
        self
    }
}

/// Told of every request a [`BeaconClient`] sends: the server's name, and
/// whether an HTTP reply came back, whatever its status.
pub type Observer = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// A request's last outcome: `None` before the first.
type Outcome = Option<core::result::Result<(), String>>;

/// What a request to a beacon server is for. A server keeps one outcome
/// for each, so a good answer for one never hides a bad answer for the
/// other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    /// Every request but the head slot's: the light client's (bootstrap,
    /// updates, headers, the checkpoint), the genesis, and the own node's
    /// version and sync state.
    Light = 0,
    /// The clock's: the server's head slot.
    Clock = 1,
}

/// A beacon API client over several servers.
pub struct BeaconClient {
    transport: Arc<dyn Transport>,
    endpoints: Vec<(BeaconEndpoint, Mutex<Option<Instant>>)>,
    waits: Vec<Arc<crate::transport::ProviderWait>>,
    rng: Rng,
    /// Each endpoint's last outcome for each purpose, the light client's
    /// and the clock's ([`Purpose`]), as [`crate::rpc::EndpointHealth`]
    /// reads them: `None` before the first request.
    outcomes: Vec<Mutex<[Outcome; 2]>>,
    /// [`BeaconClient::with_observer`].
    observer: Option<Observer>,
}

impl BeaconClient {
    /// A client over `endpoints`.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if there is none.
    pub fn new(transport: Arc<dyn Transport>, endpoints: Vec<BeaconEndpoint>) -> Result<Self> {
        Self::new_with_waits(transport, endpoints, &mut crate::transport::ProviderWaits::default())
    }

    /// Build a client sharing the source's provider advice for identical base URLs.
    ///
    /// # Errors
    ///
    /// As for [`Self::new`].
    pub fn new_with_waits(
        transport: Arc<dyn Transport>,
        endpoints: Vec<BeaconEndpoint>,
        waits: &mut crate::transport::ProviderWaits,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(Error::Config("no beacon API endpoint".into()));
        }
        let outcomes = endpoints.iter().map(|_| Mutex::new([None, None])).collect();
        Ok(BeaconClient {
            transport,
            waits: endpoints.iter().map(|e| waits.endpoint(&e.url)).collect(),
            endpoints: endpoints.into_iter().map(|e| (e, Mutex::new(None))).collect(),
            rng: Rng::new(),
            outcomes,
            observer: None,
        })
    }

    /// Reuse the same waits when a checkpoint check builds a client over a
    /// subset of these endpoints. Each client still tracks its own replies.
    #[must_use]
    pub fn provider_waits(&self) -> crate::transport::ProviderWaits {
        crate::transport::ProviderWaits(
            self.endpoints
                .iter()
                .zip(&self.waits)
                .map(|((endpoint, _), wait)| (endpoint.url.clone(), wait.clone()))
                .collect(),
        )
    }

    /// Tells `observer` of every request: the server's name, and whether a
    /// reply came back (the node counts the servers a round over them asked
    /// and heard from).
    #[must_use]
    pub fn with_observer(mut self, observer: Observer) -> Self {
        self.observer = Some(observer);
        self
    }

    /// The observer, for a client built over some of these servers.
    #[must_use]
    pub fn observer(&self) -> Option<Observer> {
        self.observer.clone()
    }

    /// Endpoint indexes in the order a bootstrap and the period updates
    /// are asked in: the [`BeaconEndpoint::primary`] servers in the
    /// configured order, then the others in a fresh random order (D154), so
    /// that no one public server takes them all. The finality update and
    /// the checkpoint check ask every server anyway.
    #[must_use]
    pub fn order(&self) -> Vec<usize> {
        let mut out: Vec<usize> = (0..self.endpoints.len()).filter(|&i| self.endpoints[i].0.primary).collect();
        let mixed: Vec<(usize, f64)> =
            (0..self.endpoints.len()).filter(|&i| !self.endpoints[i].0.primary).map(|i| (i, 1.0)).collect();
        out.extend(weighted_order(&self.rng, &mixed));
        out
    }

    /// The number of endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Always false: a client has at least one endpoint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// The endpoint at `index`.
    #[must_use]
    pub fn endpoint(&self, index: usize) -> &BeaconEndpoint {
        &self.endpoints[index].0
    }

    /// GETs `path` on endpoint `ep`; the body when the status is 200, at
    /// most [`MAX_BEACON_BODY`] bytes.
    ///
    /// The body must be one JSON value whose parsed form fits
    /// [`crate::rpc::parse_budget`] ([`crate::rpc::check_answer`]): the
    /// light client reads it into a `serde_json::Value`, which a body of
    /// dense small values (`[0,0,0,…]`) would make 32 times its size.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] for a failure or another status;
    /// [`Error::BadAnswer`] for a body that is not UTF-8 or fails the check.
    pub fn get(&self, ep: usize, path: &str) -> Result<String> {
        self.get_limited(ep, path, MAX_BEACON_BODY)
    }

    /// What this client knows of endpoint `ep`'s recent answers. It shows
    /// an error while its last answer for the light client or for the
    /// clock failed, the light client's first. The state then holds from
    /// one poll to the next, whatever order the answers came in. A pending
    /// Retry-After applies both to the light client and to the clock.
    #[must_use]
    pub fn health(&self, ep: usize) -> crate::rpc::EndpointHealth {
        let [light, clock] = self.outcomes[ep].lock().map(|l| l.clone()).unwrap_or_default();
        let asked = light.is_some() || clock.is_some();
        let last_error =
            light.and_then(core::result::Result::err).or_else(|| clock.and_then(core::result::Result::err));
        let cooling = self.waits[ep].remaining().is_some();
        crate::rpc::EndpointHealth { asked, failures: u32::from(last_error.is_some()), last_error, cooling }
    }

    /// Keeps `outcome` as endpoint `ep`'s last for `purpose`.
    fn keep(&self, ep: usize, purpose: Purpose, outcome: core::result::Result<(), String>) {
        if let Ok(mut last) = self.outcomes[ep].lock() {
            last[purpose as usize] = Some(outcome);
        }
    }

    /// [`BeaconClient::get_once`] for the light client, its outcome kept for
    /// [`BeaconClient::health`].
    fn get_limited(&self, ep: usize, path: &str, max_body: u64) -> Result<String> {
        let mut asked = false;
        let r = self.get_once(ep, path, max_body, &mut asked);
        if asked {
            self.keep(ep, Purpose::Light, r.as_ref().map(|_| ()).map_err(ToString::to_string));
        }
        r
    }

    /// One GET of `path` on endpoint `ep`, at most `max_body` bytes.
    fn get_once(&self, ep: usize, path: &str, max_body: u64, asked: &mut bool) -> Result<String> {
        let (endpoint, last) = &self.endpoints[ep];
        let ready = || {
            if let Some(left) = self.waits[ep].remaining() {
                return Err(Error::Transport {
                    endpoint: endpoint.name.clone(),
                    reason: crate::transport::ProviderWait::reason(left),
                });
            }
            Ok(())
        };
        ready()?;
        {
            let mut last = match last.lock() {
                Ok(l) => l,
                Err(p) => p.into_inner(),
            };
            if let Some(t) = *last {
                let next = t + endpoint.min_interval;
                let now = Instant::now();
                if next > now {
                    std::thread::sleep(next - now);
                }
            }
            ready()?;
            *last = Some(Instant::now());
        }
        let url = format!("{}{path}", endpoint.url);
        *asked = true;
        let reply = self.transport.get_json(&url, endpoint.timeout, max_body);
        if let Ok(reply) = &reply {
            self.waits[ep].observe(reply.retry_after);
        }
        if let Some(observe) = &self.observer {
            observe(&endpoint.name, reply.is_ok());
        }
        let reply = reply.map_err(|reason| Error::Transport { endpoint: endpoint.name.clone(), reason })?;
        if reply.status != 200 {
            let text = String::from_utf8_lossy(&reply.body[..reply.body.len().min(200)]).into_owned();
            return Err(Error::Transport {
                endpoint: endpoint.name.clone(),
                reason: format!("GET {path}: HTTP {}: {text}", reply.status),
            });
        }
        if reply.body.len() as u64 > max_body {
            return Err(Error::bad(&endpoint.name, format!("GET {path}: more than {max_body} bytes")));
        }
        crate::rpc::check_answer(&reply.body, false)
            .map_err(|e| Error::bad(&endpoint.name, format!("GET {path}: not JSON: {e}")))?;
        String::from_utf8(reply.body).map_err(|_| Error::bad(&endpoint.name, format!("GET {path}: not UTF-8")))
    }

    /// `/eth/v1/beacon/light_client/bootstrap/{root}`.
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`].
    pub fn bootstrap(&self, ep: usize, root: &[u8; 32]) -> Result<String> {
        self.get(ep, &format!("/eth/v1/beacon/light_client/bootstrap/0x{}", hex(root)))
    }

    /// `/eth/v1/beacon/light_client/updates?start_period={start}&count={count}`.
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`].
    pub fn updates(&self, ep: usize, start_period: u64, count: u64) -> Result<String> {
        self.get(ep, &format!("/eth/v1/beacon/light_client/updates?start_period={start_period}&count={count}"))
    }

    /// `/eth/v1/beacon/light_client/finality_update`.
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`].
    pub fn finality_update(&self, ep: usize) -> Result<String> {
        self.get(ep, "/eth/v1/beacon/light_client/finality_update")
    }

    /// `/eth/v1/beacon/light_client/optimistic_update`. The anchor never
    /// uses it: an optimistic header is not finalized (P27 §2.3).
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`].
    pub fn optimistic_update(&self, ep: usize) -> Result<String> {
        self.get(ep, "/eth/v1/beacon/light_client/optimistic_update")
    }

    /// What endpoint `ep` says about the block `root`: `(canonical,
    /// finalized)`, from `/eth/v1/beacon/headers/{root}`. `finalized` is
    /// `None` when the server does not report it.
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`], and [`Error::BadAnswer`] for an answer
    /// about another root or of the wrong shape.
    pub fn header_status(&self, ep: usize, root: &[u8; 32]) -> Result<(bool, Option<bool>)> {
        let name = self.endpoints[ep].0.name.clone();
        let text = self.get_limited(ep, &format!("/eth/v1/beacon/headers/0x{}", hex(root)), MAX_SMALL_BEACON_BODY)?;
        let v: Value = serde_json::from_str(&text).map_err(|e| Error::bad(&name, format!("headers: {e}")))?;
        let data = v.get("data").ok_or_else(|| Error::bad(&name, "headers: no data"))?;
        let answered = data.get("root").and_then(Value::as_str).unwrap_or_default();
        if !answered.eq_ignore_ascii_case(&format!("0x{}", hex(root))) {
            return Err(Error::bad(&name, format!("headers: asked for 0x{}, answered {answered}", hex(root))));
        }
        let canonical =
            data.get("canonical").and_then(Value::as_bool).ok_or_else(|| Error::bad(&name, "headers: no canonical"))?;
        Ok((canonical, v.get("finalized").and_then(Value::as_bool)))
    }

    /// The genesis validators root endpoint `ep` reports.
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`], and [`Error::BadAnswer`] for a malformed answer.
    pub fn genesis_validators_root(&self, ep: usize) -> Result<[u8; 32]> {
        let name = self.endpoints[ep].0.name.clone();
        let text = self.get_limited(ep, "/eth/v1/beacon/genesis", MAX_SMALL_BEACON_BODY)?;
        let v: Value = serde_json::from_str(&text).map_err(|e| Error::bad(&name, format!("genesis: {e}")))?;
        let s = v
            .pointer("/data/genesis_validators_root")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::bad(&name, "genesis: no genesis_validators_root"))?;
        lightclient::json::hex_bytes::<32>(s).map_err(|e| Error::bad(&name, format!("genesis: {e}")))
    }

    /// The head slot endpoint `ep` reports (`/eth/v1/beacon/headers/head`),
    /// which the clock reads as a time reference (B109). Nothing signs it,
    /// so it must lie between `finalized_slot`, the slot the light client
    /// verified, and [`MAX_HEAD_LEAD_SLOTS`] past it, and its start time
    /// must fit in a Unix time ([`crate::anchor::slot_start`]). A head
    /// behind finality comes from a server that is far behind; one past
    /// that range cannot be true. Either is a bad answer, kept for
    /// [`BeaconClient::health`].
    ///
    /// # Errors
    ///
    /// As [`BeaconClient::get`], and [`Error::BadAnswer`] for a malformed
    /// answer or a slot outside that range.
    pub fn head_slot(&self, ep: usize, finalized_slot: u64) -> Result<u64> {
        let name = self.endpoints[ep].0.name.clone();
        let mut asked = false;
        let r = self.get_once(ep, "/eth/v1/beacon/headers/head", MAX_SMALL_BEACON_BODY, &mut asked).and_then(|text| {
            parse_head_slot(&text, finalized_slot).map_err(|reason| Error::bad(&name, format!("head: {reason}")))
        });
        if asked {
            self.keep(ep, Purpose::Clock, r.as_ref().map(|_| ()).map_err(ToString::to_string));
        }
        r
    }
}

/// The most slots a server's head may lead the finalized slot the light
/// client verified: seven days. Finality trails the head by about 64 slots
/// when the chain is healthy; mainnet's longest stall so far was under an
/// hour.
pub const MAX_HEAD_LEAD_SLOTS: u64 = 7 * 7_200;

/// The slot at `/data/header/message/slot` of a `headers/head` answer, if
/// it lies in `finalized_slot ..= finalized_slot + MAX_HEAD_LEAD_SLOTS` and
/// its start time is a Unix time.
fn parse_head_slot(text: &str, finalized_slot: u64) -> core::result::Result<u64, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let s = v.pointer("/data/header/message/slot").and_then(Value::as_str).ok_or("no slot")?;
    let slot: u64 = s.parse().map_err(|_| format!("the slot {s:?} is not a number"))?;
    let last = finalized_slot.saturating_add(MAX_HEAD_LEAD_SLOTS);
    if slot < finalized_slot || slot > last || crate::anchor::slot_start(slot).is_none() {
        return Err(format!(
            "slot {slot} is outside {finalized_slot}..={last}, from the verified finalized slot to seven days past it"
        ));
    }
    Ok(slot)
}

/// Lowercase hex without a prefix.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    ethverify::alloy_primitives::hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::HttpReply;

    #[test]
    fn provider_wait_covers_clock_and_light_without_counting_unsent_requests() {
        struct Busy;
        impl Transport for Busy {
            fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> std::result::Result<HttpReply, String> {
                panic!("unexpected POST")
            }

            fn get_json(&self, url: &str, _: Duration, _: u64) -> std::result::Result<HttpReply, String> {
                let busy = url.starts_with("https://one.example/");
                let retry_after = busy.then(|| Duration::from_secs(90));
                Ok(HttpReply { status: if busy { 503 } else { 200 }, body: b"{}".to_vec(), retry_after })
            }
        }

        let endpoints = vec![
            BeaconEndpoint::new("busy", "https://one.example"),
            BeaconEndpoint::new("other", "https://two.example"),
        ];
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let client = BeaconClient::new(Arc::new(Busy), endpoints).unwrap().with_observer(Arc::new(move |name, ok| {
            record.lock().unwrap().push((name.to_string(), ok));
        }));
        assert!(client.get(0, "/one").is_err());
        let first = client.health(0);
        assert!(first.cooling && first.last_error.as_deref().unwrap().contains("503"));
        assert!(client.head_slot(0, 1).is_err());
        assert!(client.get(0, "/two").is_err());
        assert_eq!(client.health(0).last_error, first.last_error);
        assert_eq!(client.get(1, "/one").unwrap(), "{}");
        assert!(!client.health(1).cooling);
        assert_eq!(*seen.lock().unwrap(), [("busy".to_string(), true), ("other".to_string(), true)]);
    }

    /// Answers every GET with one body and records the limits asked for.
    struct Fixed {
        body: Vec<u8>,
        limits: Mutex<Vec<u64>>,
    }

    impl Transport for Fixed {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> std::result::Result<HttpReply, String> {
            Err("no POST".into())
        }

        fn get_json(&self, _: &str, _: Duration, max_body: u64) -> std::result::Result<HttpReply, String> {
            self.limits.lock().unwrap().push(max_body);
            Ok(HttpReply { status: 200, body: self.body.clone(), retry_after: None })
        }
    }

    fn client(body: Vec<u8>) -> (Arc<Fixed>, BeaconClient) {
        let t = Arc::new(Fixed { body, limits: Mutex::new(vec![]) });
        let c = BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b", "http://beacon.example")]).unwrap();
        (t, c)
    }

    /// Security review M8: the light client reads beacon answers into a
    /// `serde_json::Value`, so an answer of dense small values is refused
    /// here first; the small routes read at most 1 MiB.
    #[test]
    fn dense_answers_are_refused_and_small_routes_have_small_limits() {
        let dense = format!("{{\"data\":[{}]}}", vec!["0"; 1 << 20].join(",")).into_bytes();
        let (_, c) = client(dense);
        let e = c.finality_update(0).unwrap_err().to_string();
        assert!(e.contains("too much memory"), "{e}");

        let root = [7u8; 32];
        let ok = format!(r#"{{"data":{{"root":"0x{}","canonical":true}},"finalized":true}}"#, hex(&root));
        let (t, c) = client(ok.into_bytes());
        assert_eq!(c.header_status(0, &root).unwrap(), (true, Some(true)));
        assert!(c.finality_update(0).is_ok());
        assert_eq!(*t.limits.lock().unwrap(), [MAX_SMALL_BEACON_BODY, MAX_BEACON_BODY]);
    }

    fn head(slot: &str) -> Vec<u8> {
        format!(r#"{{"data":{{"header":{{"message":{{"slot":"{slot}"}}}}}}}}"#).into_bytes()
    }

    /// A server whose head answer is bad and whose light-client answers are
    /// good reads as failing at every poll, whichever came last; a good
    /// head answer ends it. Before, the state flipped with the order.
    #[test]
    fn a_bad_head_answer_stays_failing_beside_good_light_client_answers() {
        let f = 13_000_000;
        let (_, c) = client(head(&u64::MAX.to_string()));
        assert!(!c.health(0).asked);
        assert!(c.head_slot(0, f).is_err());
        assert!(c.get(0, "/eth/v1/beacon/light_client/finality_update").is_ok(), "any body: one JSON value");
        let h = c.health(0);
        assert!(h.asked && h.failures == 1 && h.last_error.as_deref().is_some_and(|m| m.contains("head")), "{h:?}");
        assert!(c.get(0, "/eth/v1/beacon/light_client/finality_update").is_ok());
        assert!(c.health(0).last_error.is_some_and(|m| m.contains("head")), "still, after another good answer");
        c.keep(0, Purpose::Clock, Ok(()));
        assert_eq!(c.health(0).last_error, None, "a good head answer ends it");
        c.keep(0, Purpose::Light, Err("bootstrap: refused".into()));
        assert_eq!(c.health(0).last_error.as_deref(), Some("bootstrap: refused"));
    }

    /// B109 (Codex ETH-01): a head slot is unchecked, so it must lie in the
    /// range the verified finalized slot allows and have a start time; an
    /// impossible one is the server's bad answer, never an overflow.
    #[test]
    fn an_impossible_head_slot_is_a_bad_answer() {
        let f = 13_000_000;
        let (t, c) = client(head(&(f + 64).to_string()));
        assert_eq!(c.head_slot(0, f).unwrap(), f + 64);
        assert!(c.health(0).last_error.is_none());
        assert_eq!(*t.limits.lock().unwrap(), [MAX_SMALL_BEACON_BODY]);
        let overflow = (u64::MAX - lightclient::config::MAINNET_GENESIS_TIME) / 12 + 1;
        for slot in [
            u64::MAX.to_string(),
            overflow.to_string(),
            (f - 1).to_string(),
            (f + MAX_HEAD_LEAD_SLOTS + 1).to_string(),
            "-1".into(),
            "0x10".into(),
            String::new(),
        ] {
            let (_, c) = client(head(&slot));
            let e = c.head_slot(0, f).unwrap_err();
            assert!(matches!(e, Error::BadAnswer { .. }), "{slot}: {e}");
            assert!(c.health(0).last_error.is_some_and(|m| m.contains("head")), "{slot}: kept for the status");
        }
        // Past a finalized slot near the top the range saturates; the start
        // time still has to exist.
        assert!(client(head(&u64::MAX.to_string())).1.head_slot(0, overflow - 1).is_err());
        assert!(client(br#"{"data":{}}"#.to_vec()).1.head_slot(0, f).is_err(), "no slot");
        assert!(client(head(&f.to_string())).1.head_slot(0, f).is_ok(), "the finalized slot itself");
        let last = f + MAX_HEAD_LEAD_SLOTS;
        assert!(client(head(&last.to_string())).1.head_slot(0, f).is_ok(), "seven days past it");
        assert_eq!(crate::anchor::slot_start(overflow), None);
        assert_eq!(crate::anchor::slot_start(0), Some(lightclient::config::MAINNET_GENESIS_TIME));
        assert_eq!(
            crate::anchor::slot_start((i64::MAX as u64 - lightclient::config::MAINNET_GENESIS_TIME) / 12 + 1),
            None
        );
    }
}
