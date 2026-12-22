//! The JSON-RPC client: batching, id matching, retries, failover, rate
//! limits and remembered missing methods, against a mock transport.

mod common;

use common::{client, Handler, Mock};
use eth::rpc::{Call, Endpoint, RetryPolicy, RpcClient};
use eth::Error;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn echo() -> Handler {
    Arc::new(|method, params| match method {
        "echo" => Ok(params[0].clone()),
        "fail" => Err(json!({"code": -32000, "message": "header not found"})),
        _ => Err(json!({"code": -32601, "message": "the method does not exist"})),
    })
}

#[test]
fn batches_split_and_match_ids() {
    let mock = Mock::new();
    mock.serve("a", echo());
    let rpc = client(&mock, &["a"]);
    let calls: Vec<Call> = (0..20).map(|i| Call::new("echo", json!([i]))).collect();
    let answers = rpc.batch_on(0, &calls).unwrap();
    // The mock answers each batch in reverse order; the client matches ids.
    let got: Vec<Value> = answers.into_iter().map(Result::unwrap).collect();
    assert_eq!(got, (0..20).map(|i| json!(i)).collect::<Vec<_>>());
    // Batches of at most 7: 20 calls take 3 exchanges.
    assert_eq!(mock.requests("a"), 3);
    let stats = rpc.stats();
    assert_eq!((stats.requests, stats.calls), (3, 20));
}

#[test]
fn per_call_errors_stay_per_call() {
    let mock = Mock::new();
    mock.serve("a", echo());
    let rpc = client(&mock, &["a"]);
    let calls = vec![Call::new("echo", json!([1])), Call::new("fail", json!([])), Call::new("echo", json!([3]))];
    let answers = rpc.batch_on(0, &calls).unwrap();
    assert_eq!(answers[0].as_ref().unwrap(), &json!(1));
    assert!(matches!(&answers[1], Err(Error::Rpc { code: -32000, .. })));
    assert_eq!(answers[2].as_ref().unwrap(), &json!(3));
}

#[test]
fn transient_http_failures_are_retried() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.fail_next("a", &[429, 503]);
    let rpc = client(&mock, &["a"]);
    assert_eq!(rpc.call_on(0, "echo", json!([5])).unwrap(), json!(5));
    assert_eq!(mock.requests("a"), 3);
    assert_eq!(rpc.stats().retries, 2);
    // Past the policy's attempts, the failure is reported.
    mock.fail_next("a", &[502, 502, 502]);
    assert!(matches!(rpc.call_on(0, "echo", json!([5])), Err(Error::Transport { .. })));
    // A refusal is not retried.
    mock.fail_next("a", &[403]);
    let before = mock.requests("a");
    assert!(matches!(rpc.call_on(0, "echo", json!([5])), Err(Error::Transport { .. })));
    assert_eq!(mock.requests("a"), before + 1);
}

#[test]
fn busy_json_rpc_errors_are_retried() {
    let mock = Mock::new();
    let n = Arc::new(AtomicU64::new(0));
    let n2 = n.clone();
    mock.serve(
        "a",
        Arc::new(move |_, params| {
            if n2.fetch_add(1, Ordering::Relaxed) < 2 {
                Err(json!({"code": -32005, "message": "rate limit exceeded"}))
            } else {
                Ok(params[0].clone())
            }
        }),
    );
    let rpc = client(&mock, &["a"]);
    assert_eq!(rpc.call_on(0, "echo", json!(["x"])).unwrap(), json!("x"));
    let answers = rpc.batch_on(0, &[Call::new("echo", json!([1])), Call::new("echo", json!([2]))]).unwrap();
    assert!(answers.iter().all(Result::is_ok));
}

#[test]
fn missing_methods_are_remembered_and_skipped() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", Arc::new(|method, _| Ok(json!(format!("b:{method}")))));
    let rpc = client(&mock, &["a", "b"]);
    assert!(rpc.supports(0, "eth_getBlockReceipts"));
    assert!(matches!(rpc.call_on(0, "eth_getBlockReceipts", json!([])), Err(Error::Rpc { code: -32601, .. })));
    assert!(!rpc.supports(0, "eth_getBlockReceipts"));
    // Failover goes to the server that has it, without asking "a" again.
    let before = mock.requests("a");
    assert_eq!(rpc.call("eth_getBlockReceipts", json!([])).unwrap(), json!("b:eth_getBlockReceipts"));
    assert_eq!(mock.requests("a"), before);
}

#[test]
fn first_ok_fails_over_and_reports_every_server() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", echo());
    let rpc = client(&mock, &["a", "b"]);
    // "a" fails the caller's check; "b" passes. The mix picks either first,
    // so ask until "a" has been tried.
    let mut tried = Vec::new();
    for _ in 0..64 {
        tried.clear();
        let v = rpc
            .first_ok("x", "echo", |ep| {
                tried.push(ep);
                if ep == 0 {
                    // What a failed check of a server's answer looks like.
                    Err(Error::Verify {
                        endpoint: Some("a".into()),
                        error: ethverify::Error::ReceiptsRootMismatch {
                            number: 1,
                            header: ethverify::B256::ZERO,
                            computed: ethverify::B256::repeat_byte(1),
                        },
                    })
                } else {
                    rpc.call_on(ep, "echo", json!([7]))
                }
            })
            .unwrap();
        assert_eq!(v, json!(7));
        if tried.contains(&0) {
            break;
        }
    }
    assert_eq!(tried, vec![0, 1]);
    // "a" now has a failure: it rests, and is tried last.
    assert!(rpc.backoff(0).is_some_and(|d| d > Duration::from_secs(9)));
    assert_eq!(rpc.order(), vec![1, 0]);
    let err = rpc.first_ok("y", "echo", |ep| rpc.call_on(ep, "fail", json!([]))).unwrap_err();
    match err {
        Error::Unavailable { what, attempts } => {
            assert_eq!(what, "y");
            assert_eq!(attempts.len(), 2);
        }
        e => panic!("{e}"),
    }
}

#[test]
fn a_schema_pause_stops_failover() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", echo());
    let rpc = client(&mock, &["a", "b"]);
    let mut tried = 0;
    let err = rpc
        .first_ok("x", "echo", |_| -> eth::Result<()> {
            tried += 1;
            Err(Error::Verify { endpoint: None, error: ethverify::Error::UnknownFormat("a new fork".into()) })
        })
        .unwrap_err();
    assert!(err.is_schema_pause());
    assert_eq!(tried, 1);
}

/// A server whose batch answers are malformed in one chosen way.
struct Malformed(&'static str);

impl eth::Transport for Malformed {
    fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        let v: Value = serde_json::from_slice(body).unwrap();
        let n = v.as_array().map_or(0, Vec::len);
        let item = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": "0x1"});
        let reply = match self.0 {
            "refuse" if v.is_array() => {
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "batch too large"}})
            }
            "duplicate" => Value::Array((0..n).map(|_| item(json!(0))).collect()),
            "short" => Value::Array((0..n.saturating_sub(1)).map(|i| item(json!(i))).collect()),
            "unknown-id" => Value::Array((0..n).map(|i| item(json!(i + 100))).collect()),
            "not-json" => return Ok(eth::HttpReply { status: 200, body: b"<html>".to_vec(), retry_after: None }),
            _ => json!({"jsonrpc": "2.0", "id": 1}),
        };
        Ok(eth::HttpReply { status: 200, body: serde_json::to_vec(&reply).unwrap(), retry_after: None })
    }

    fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        unreachable!()
    }
}

#[test]
fn malformed_batch_answers_are_refused() {
    let calls = [Call::new("echo", json!([1])), Call::new("echo", json!([2]))];
    let server = |how| RpcClient::new(Arc::new(Malformed(how)), vec![Endpoint::new("m", "m")], common::quick_retry());
    let r = server("refuse").unwrap();
    // A batch refused for its size goes again as single calls (B66); this
    // server answers those without a result.
    let answers = r.batch_on(0, &calls).unwrap();
    assert!(answers.iter().all(|a| matches!(a, Err(Error::BadAnswer { .. }))), "{answers:?}");
    assert_eq!(r.batch_size(0), 1);
    // A single answer without a result.
    assert!(matches!(r.call_on(0, "echo", json!([1])), Err(Error::BadAnswer { .. })));
    for how in ["duplicate", "short", "unknown-id", "not-json"] {
        let err = server(how).unwrap().batch_on(0, &calls).unwrap_err();
        assert!(matches!(err, Error::BadAnswer { .. }), "{how}: {err}");
    }
}

#[test]
fn rate_limit_spaces_requests() {
    let mock = Mock::new();
    mock.serve("a", echo());
    let rpc = RpcClient::new(
        mock.clone(),
        vec![Endpoint::new("a", "a").with_rate(50.0).with_batch(10)],
        RetryPolicy::default(),
    )
    .unwrap();
    let start = Instant::now();
    for i in 0..6 {
        rpc.call_on(0, "echo", json!([i])).unwrap();
    }
    // Six calls at 50 a second: the sixth waits at least 5 * 20 ms.
    assert!(start.elapsed() >= Duration::from_millis(95), "{:?}", start.elapsed());
}

#[test]
fn configuration_is_checked() {
    let mock = Mock::new();
    assert!(matches!(RpcClient::new(mock.clone(), vec![], RetryPolicy::default()), Err(Error::Config(_))));
    let bad = Endpoint::new("a", "a").with_rate(0.0);
    assert!(matches!(RpcClient::new(mock, vec![bad], RetryPolicy::default()), Err(Error::Config(_))));
}

/// Finding 4: a `Retry-After` longer than the policy's maximum is not
/// waited out. The server cools down, the request fails over at once, and
/// no worker sends it anything until the cooldown ends.
#[test]
fn a_long_retry_after_fails_over_instead_of_blocking() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", echo());
    mock.fail_next_with_retry_after("a", 429, 3_600);
    // "a" first while healthy, so the first call meets the Retry-After.
    let endpoints = vec![
        Endpoint::new("a", "a").with_rate(1_000_000.0).as_primary(),
        Endpoint::new("b", "b").with_rate(1_000_000.0),
    ];
    let rpc = RpcClient::new(mock.clone(), endpoints, common::quick_retry()).unwrap();
    let start = Instant::now();
    assert_eq!(rpc.call("echo", json!([1])).unwrap(), json!(1));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    assert_eq!(mock.requests("a"), 1);
    assert!(rpc.cooldown(0).is_some_and(|d| d > Duration::from_secs(3_500)));
    // "a" goes last, and a call to it fails without a request.
    assert_eq!(rpc.order(), vec![1, 0]);
    assert!(matches!(rpc.call_on(0, "echo", json!([2])), Err(Error::Transport { .. })));
    assert_eq!(mock.requests("a"), 1);
    assert_eq!(rpc.stats().cooled, 1);
    assert_eq!(rpc.call("echo", json!([3])).unwrap(), json!(3));
    assert_eq!(mock.requests("a"), 1);
}

/// A `Retry-After` within the maximum is waited out by the worker whose
/// request it answered, and the request is sent again.
#[test]
fn a_short_retry_after_is_waited_out() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.fail_next_with_retry_after("a", 503, 1);
    let rpc = client(&mock, &["a"]);
    let start = Instant::now();
    assert_eq!(rpc.call_on(0, "echo", json!([5])).unwrap(), json!(5));
    assert!(start.elapsed() >= Duration::from_millis(990), "{:?}", start.elapsed());
    assert!(rpc.cooldown(0).is_none());
    assert_eq!(mock.requests("a"), 2);
}

/// Finding 10: a batch whose calls have caps reads at most their sum, and
/// an answer over it is refused.
#[test]
fn capped_batches_limit_the_answer() {
    let mock = Mock::new();
    mock.serve("a", Arc::new(|_, params| Ok(json!("x".repeat(params[0].as_u64().unwrap() as usize)))));
    let rpc = client(&mock, &["a"]);
    let calls = [Call::new("big", json!([100])), Call::new("big", json!([100]))];
    let answers = rpc.batch_on_capped(0, &calls, &[200, 200]).unwrap();
    assert!(answers.iter().all(Result::is_ok));
    let limit = mock.limits.lock().unwrap().last().unwrap().1;
    assert!(limit < 2_000, "{limit}");
    // The same calls with answers ten times their caps.
    let calls = [Call::new("big", json!([2_000])), Call::new("big", json!([2_000]))];
    assert!(rpc.batch_on_capped(0, &calls, &[200, 200]).is_err());
    // Uncapped calls read up to the endpoint's limit.
    assert!(rpc.batch_on(0, &calls).is_ok());
    assert_eq!(mock.limits.lock().unwrap().last().unwrap().1, eth::transport::MAX_BODY_BYTES);
    // Sizes are counted from the bodies received.
    assert!(rpc.method_bytes("big") > 4_000);
}

/// Security review M8: the endpoint's limit is lower now, but one block's
/// receipts are read up to their own cap (from the block's authenticated
/// gas use) even above it; a batch of several calls never exceeds it.
#[test]
fn one_capped_call_may_exceed_the_endpoint_limit_a_batch_may_not() {
    let mock = Mock::new();
    mock.serve("a", Arc::new(|_, params| Ok(json!("x".repeat(params[0].as_u64().unwrap() as usize)))));
    let endpoints = vec![Endpoint::new("a", "a").with_rate(1_000_000.0).with_max_response(1_000)];
    let rpc = RpcClient::new(mock.clone(), endpoints, RetryPolicy { attempts: 1, ..RetryPolicy::default() }).unwrap();
    let one = [Call::new("big", json!([1_500]))];
    assert!(rpc.batch_on_capped(0, &one, &[2_000]).unwrap()[0].is_ok());
    assert!(mock.limits.lock().unwrap().last().unwrap().1 > 2_000);
    let two = [Call::new("big", json!([10])), Call::new("big", json!([10]))];
    assert!(rpc.batch_on_capped(0, &two, &[2_000, 2_000]).is_ok());
    assert_eq!(mock.limits.lock().unwrap().last().unwrap().1, 1_000);
    // Uncapped, one call reads the endpoint's limit (and its envelope).
    assert!(rpc.batch_on(0, &one).is_err());
}

/// Security review M8: an answer of dense small values is refused before
/// it is built, as a malformed answer that is not tried again.
#[test]
fn a_dense_answer_is_refused_and_not_retried() {
    let mock = Mock::new();
    mock.serve("a", Arc::new(|_, _| Ok(Value::Array(vec![json!(0); 1_000_000]))));
    let rpc = client(&mock, &["a"]);
    let e = rpc.call_on(0, "dense", json!([])).unwrap_err().to_string();
    assert!(e.contains("too much memory"), "{e}");
    assert_eq!(mock.requests("a"), 1);
}

/// A server that takes batches of at most `max` calls and refuses larger
/// ones the way `style` says, as public servers do (B66). It answers
/// `echo` and records the size of every exchange (1 for a plain call).
struct Picky {
    max: usize,
    style: &'static str,
    sizes: std::sync::Mutex<Vec<usize>>,
}

impl Picky {
    fn new(max: usize, style: &'static str) -> Arc<Self> {
        Arc::new(Picky { max, style, sizes: std::sync::Mutex::new(Vec::new()) })
    }

    fn sizes(&self) -> Vec<usize> {
        self.sizes.lock().unwrap().clone()
    }
}

impl eth::Transport for Picky {
    fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        let v: Value = serde_json::from_slice(body).unwrap();
        let n = v.as_array().map_or(1, Vec::len);
        self.sizes.lock().unwrap().push(n);
        let reply =
            |status: u16, v: Value| Ok(eth::HttpReply { status, body: v.to_string().into_bytes(), retry_after: None });
        let error = |id: Value, code: i64, message: &str| json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}});
        if n > self.max {
            let ids: Vec<Value> =
                v.as_array().map_or_else(|| vec![v["id"].clone()], |a| a.iter().map(|c| c["id"].clone()).collect());
            return match self.style {
                // dRPC's free plan.
                "http500" => {
                    let m = "Batch of more than 3 requests are not allowed on free plan, to use this feature register paid account at drpc.org";
                    reply(500, Value::Array(ids.into_iter().map(|id| error(id, 31, m)).collect()))
                }
                // Nodies.
                "object" => reply(
                    200,
                    error(
                        Value::Null,
                        -32600,
                        "Batch too large: maximum allowed is 3 requests per batch on your current plan",
                    ),
                ),
                // Flashbots.
                _ => reply(
                    200,
                    Value::Array(
                        ids.into_iter().map(|id| error(id, -32014, "too many RPC calls in batch request")).collect(),
                    ),
                ),
            };
        }
        let answer = |c: &Value| json!({"jsonrpc": "2.0", "id": c["id"], "result": c["params"][0]});
        match &v {
            Value::Array(calls) => reply(200, Value::Array(calls.iter().map(answer).collect())),
            call => reply(200, answer(call)),
        }
    }

    fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        unreachable!()
    }
}

/// B66: a server that refuses batches over 3 (dRPC's free plan with HTTP
/// 500, Nodies with an error object, Flashbots with an error per call) is
/// not asked the same batch again as if it were busy: the batch is halved
/// until the server takes it, and the size that worked is kept.
#[test]
fn a_batch_refused_for_its_size_is_halved_and_the_size_kept() {
    for style in ["http500", "object", "items"] {
        let server = Picky::new(3, style);
        let ep = Endpoint::new("picky", "picky").with_rate(1_000_000.0).with_batch(25);
        let rpc = RpcClient::new(server.clone(), vec![ep], RetryPolicy::default()).unwrap();
        let calls: Vec<Call> = (0..25).map(|i| Call::new("echo", json!([i]))).collect();
        let got: Vec<Value> = rpc.batch_on(0, &calls).unwrap().into_iter().map(Result::unwrap).collect();
        assert_eq!(got, (0..25).map(|i| json!(i)).collect::<Vec<_>>(), "{style}");
        // 25, 12 and 6 refused, once each, without a retry's wait; then
        // eight batches of 3 and a single call.
        assert_eq!(server.sizes(), [25, 12, 6, 3, 3, 3, 3, 3, 3, 3, 3, 1], "{style}");
        assert_eq!(rpc.batch_size(0), 3, "{style}");
        let stats = rpc.stats();
        assert_eq!((stats.retries, stats.shrunk), (0, 3), "{style}");
        // The next batch starts at the size that worked.
        rpc.batch_on(0, &calls[..7]).unwrap();
        assert_eq!(server.sizes()[12..], [3, 3, 1], "{style}");
        assert_eq!(rpc.share(0).batch, 3);
    }
}

/// B66: a server that refuses even single calls in those words fails them
/// as a real error, once each; the call goes to the next server.
#[test]
fn a_refusal_of_single_calls_is_a_real_failure() {
    let server = Picky::new(0, "object");
    let rpc = RpcClient::new(
        server.clone(),
        vec![Endpoint::new("picky", "picky").with_rate(1_000_000.0).with_batch(5)],
        common::quick_retry(),
    )
    .unwrap();
    let calls: Vec<Call> = (0..5).map(|i| Call::new("echo", json!([i]))).collect();
    let answers = rpc.batch_on(0, &calls).unwrap();
    assert!(answers.iter().all(|a| matches!(a, Err(Error::Rpc { code: -32600, .. }))), "{answers:?}");
    assert_eq!(server.sizes(), [5, 2, 1, 1, 1, 1, 1]);
    assert_eq!(rpc.batch_size(0), 1);
    // A busy server's HTTP 500 is still retried, and its batches keep
    // their size.
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.fail_next("a", &[500]);
    let rpc = client(&mock, &["a"]);
    assert!(rpc.batch_on(0, &calls).unwrap().iter().all(Result::is_ok));
    assert_eq!((mock.requests("a"), rpc.batch_size(0), rpc.stats().retries), (2, 7, 1));
}

/// Requests made through `call`, counted per server.
fn spread(mock: &Mock, rpc: &RpcClient, n: u64) -> Vec<u64> {
    let before: Vec<u64> = ["a", "b", "c"].iter().map(|u| mock.requests(u)).collect();
    for i in 0..n {
        assert_eq!(rpc.call("echo", json!([i])).unwrap(), json!(i));
    }
    ["a", "b", "c"].iter().zip(before).map(|(u, b)| mock.requests(u) - b).collect()
}

/// B67 (D154): requests go to the healthy servers of a role at random, each
/// with a chance in proportion to its rate, not to the first one.
#[test]
fn requests_are_spread_across_the_healthy_servers() {
    let mock = Mock::new();
    for u in ["a", "b", "c"] {
        mock.serve(u, echo());
    }
    let rpc = client(&mock, &["a", "b", "c"]);
    let got = spread(&mock, &rpc, 3_000);
    // 1,000 each expected; the bounds are ten standard deviations wide.
    assert!(got.iter().all(|&n| (740..=1_260).contains(&n)), "{got:?}");
    for (ep, &n) in got.iter().enumerate() {
        assert_eq!(rpc.share(ep).calls, n);
    }
    // A server allowed twice the rate gets about twice the share.
    let endpoints = vec![
        Endpoint::new("a", "a").with_rate(1_000_000.0),
        Endpoint::new("b", "b").with_rate(1_000_000.0),
        Endpoint::new("c", "c").with_rate(2_000_000.0),
    ];
    let rpc = RpcClient::new(mock.clone(), endpoints, common::quick_retry()).unwrap();
    let got = spread(&mock, &rpc, 4_000);
    assert!((780..=1_220).contains(&got[0]) && (780..=1_220).contains(&got[1]), "{got:?}");
    assert!((1_700..=2_300).contains(&got[2]), "{got:?}");
}

/// B67: a server that fails rests while the others share its work, and
/// comes back after a success; the operator's own node, marked primary,
/// takes everything while it is healthy.
#[test]
fn a_failing_server_rests_and_the_others_take_its_share() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", common::dying(echo(), 0));
    mock.serve("c", echo());
    let rpc = client(&mock, &["a", "b", "c"]);
    let got = spread(&mock, &rpc, 600);
    // "b" fails its first request, then rests for the whole run.
    assert_eq!(got[1], 1, "{got:?}");
    assert_eq!(got[0] + got[2], 600, "{got:?}");
    assert!(got[0] > 200 && got[2] > 200, "{got:?}");
    assert!(rpc.backoff(1).is_some());
    assert_eq!(rpc.order().last(), Some(&1));
    assert_eq!(rpc.share(1).failures, 1);
    // When the healthy ones fail too, the resting server is still asked.
    let err = rpc.first_ok("x", "echo", |ep| rpc.call_on(ep, "fail", json!([]))).unwrap_err();
    assert!(matches!(&err, Error::Unavailable { attempts, .. } if attempts.len() == 3), "{err}");
    // A success makes it healthy again.
    rpc.note_success(1);
    assert!(rpc.backoff(1).is_none());

    let mock = Mock::new();
    for u in ["own", "a", "b"] {
        mock.serve(u, echo());
    }
    let endpoints = vec![
        Endpoint::new("own", "own").with_rate(1_000_000.0).as_primary(),
        Endpoint::new("a", "a").with_rate(1_000_000.0),
        Endpoint::new("b", "b").with_rate(1_000_000.0),
    ];
    let rpc = RpcClient::new(mock.clone(), endpoints, common::quick_retry()).unwrap();
    for i in 0..50 {
        rpc.call("echo", json!([i])).unwrap();
    }
    assert_eq!((mock.requests("own"), mock.requests("a"), mock.requests("b")), (50, 0, 0));
    rpc.note_failure(0);
    for i in 0..200 {
        rpc.call("echo", json!([i])).unwrap();
    }
    assert_eq!(mock.requests("own"), 50);
    assert!(mock.requests("a") > 50 && mock.requests("b") > 50);
}

/// The prove routes' client (`with_rpc_errors_as_answers`): a pruning
/// server's error reply to an old block's `eth_getProof` is an answer, so
/// a hundred of them leave it healthy, with no rest; a transport failure
/// still rests it. The node's own client, the default, rests a server on
/// an error reply as before.
#[test]
fn error_replies_rest_no_server_in_a_client_that_takes_them_as_answers() {
    let pruned: Handler = Arc::new(|_, _| {
        Err(json!({"code": -32000, "message": "missing trie node 5f2c (path ) state is not available"}))
    });
    let mock = Mock::new();
    mock.serve("a", pruned.clone());
    mock.serve("b", pruned);
    let rpc = client(&mock, &["a", "b"]).with_rpc_errors_as_answers();
    for _ in 0..100 {
        let e = rpc.first_ok("proof", "eth_getProof", |ep| rpc.call_on(ep, "eth_getProof", json!([]))).unwrap_err();
        assert!(matches!(&e, Error::Unavailable { attempts, .. } if attempts.len() == 2), "{e}");
    }
    for ep in 0..2 {
        assert_eq!((rpc.share(ep).failures, rpc.health(ep).failures, rpc.backoff(ep)), (0, 0, None), "{ep}");
    }
    assert_eq!(mock.requests("a") + mock.requests("b"), 200, "each server asked each time");
    // A transport failure, each retry a 502: that server rests, the other,
    // which answered with an error, doesn't.
    mock.fail_next("a", &[502, 502, 502]);
    assert!(rpc.first_ok("proof", "eth_getProof", |ep| rpc.call_on(ep, "eth_getProof", json!([]))).is_err());
    assert!(rpc.backoff(0).is_some_and(|d| d > Duration::from_secs(9)));
    assert_eq!((rpc.share(0).failures, rpc.backoff(1)), (1, None));
    // The node's own client: one error reply rests the server.
    let own = client(&mock, &["b"]);
    assert!(own.first_ok("proof", "eth_getProof", |ep| own.call_on(ep, "eth_getProof", json!([]))).is_err());
    assert!(own.backoff(0).is_some());
}

/// B113 (Codex ETH-02): a server that answers only JSON-RPC errors gets
/// traffic but no accepted data; the one whose answer passed does. With
/// the default four attempts the busy server has four answered calls and
/// the good one one, and only the good one's call is accepted.
#[test]
fn a_server_answering_only_errors_supplies_no_accepted_data() {
    let mock = Mock::new();
    mock.serve("busy", Arc::new(|_, _| Err(json!({"code": -32005, "message": "busy"}))));
    mock.serve("good", echo());
    let endpoints = vec![
        Endpoint::new("busy", "busy").with_rate(1_000_000.0).as_primary(),
        Endpoint::new("good", "good").with_rate(1_000_000.0),
    ];
    let quick = RetryPolicy { attempts: 4, ..common::quick_retry() };
    let rpc = RpcClient::new(mock.clone(), endpoints, quick).unwrap();
    assert_eq!(rpc.first_ok("x", "echo", |ep| rpc.call_on(ep, "echo", json!([7]))).unwrap(), json!(7));
    let (busy, good) = (rpc.share(0), rpc.share(1));
    assert_eq!((busy.calls, busy.accepted, busy.failures), (4, 0, 1), "traffic, kept as a diagnostic");
    assert_eq!((good.calls, good.accepted, good.failures), (1, 1, 0));
    // An answer that fails the caller's check is traffic too, not data.
    let checked = |ep: usize| match rpc.call_on(ep, "echo", json!([1]))? {
        v if v == json!(2) => Ok(v),
        _ => Err(Error::BadAnswer { endpoint: rpc.endpoint(ep).name.clone(), reason: "not the value asked".into() }),
    };
    assert!(rpc.first_ok("y", "echo", checked).is_err());
    assert_eq!((rpc.share(1).calls, rpc.share(1).accepted), (2, 1));
    // A batch counts its calls; the caller names what it checked itself.
    let calls: Vec<Call> = (0..5).map(|i| Call::new("echo", json!([i]))).collect();
    let n = rpc.first_ok("z", "echo", |ep| Ok(rpc.batch_on(ep, &calls)?.len())).unwrap();
    assert_eq!((n, rpc.share(1).accepted), (5, 6));
    rpc.note_accepted(1, 3);
    assert_eq!(rpc.share(1).accepted, 9);
}

/// B113: other threads' calls to the same server count for their own
/// reads. Eight threads each read once; the four whose check fails add
/// nothing.
#[test]
fn accepted_calls_are_counted_per_read_across_threads() {
    let mock = Mock::new();
    mock.serve("a", echo());
    let rpc = client(&mock, &["a"]);
    std::thread::scope(|s| {
        for w in 0..8u64 {
            let rpc = &rpc;
            s.spawn(move || {
                let _ = rpc.first_ok("w", "echo", |ep| {
                    let calls: Vec<Call> = (0..10).map(|i| Call::new("echo", json!([i]))).collect();
                    rpc.batch_on(ep, &calls)?;
                    if w % 2 == 0 {
                        Ok(())
                    } else {
                        Err(Error::BadAnswer { endpoint: "a".into(), reason: "refused by the check".into() })
                    }
                });
            });
        }
    });
    assert_eq!((rpc.share(0).calls, rpc.share(0).accepted), (80, 40));
}

/// rc.8 join speed: a failure that took longer than `slow_failure` (a
/// timeout, a 504 after a minute) is not sent to the same server again;
/// the call fails over at once. A quick failure is still retried there.
#[test]
fn a_slow_failure_fails_over_instead_of_retrying() {
    let mock = Mock::new();
    mock.serve(
        "slow",
        Arc::new(|_, _| {
            std::thread::sleep(Duration::from_millis(80));
            Err(json!({"code": -32005, "message": "busy"}))
        }),
    );
    mock.serve("good", echo());
    let endpoints = vec![
        Endpoint::new("slow", "slow").with_rate(1_000_000.0).as_primary(),
        Endpoint::new("good", "good").with_rate(1_000_000.0),
    ];
    // HTTP 504 after the wait, as a gateway that gave up.
    struct Gateway(Arc<Mock>);
    impl eth::Transport for Gateway {
        fn post_json(&self, url: &str, body: &[u8], t: Duration, max: u64) -> Result<eth::HttpReply, String> {
            if url == "slow" {
                std::thread::sleep(Duration::from_millis(80));
                return Ok(eth::HttpReply { status: 504, body: b"gateway timeout".to_vec(), retry_after: None });
            }
            self.0.post_json(url, body, t, max)
        }
        fn get_json(&self, url: &str, t: Duration, max: u64) -> Result<eth::HttpReply, String> {
            self.0.get_json(url, t, max)
        }
    }
    let policy = RetryPolicy { attempts: 4, slow_failure: Duration::from_millis(40), ..common::quick_retry() };
    let rpc = RpcClient::new(Arc::new(Gateway(mock.clone())), endpoints, policy).unwrap();
    assert_eq!(rpc.call("echo", json!([3])).unwrap(), json!(3));
    assert_eq!(rpc.share(0).requests, 1, "the slow 504 was not sent again");
    assert_eq!(rpc.stats().retries, 0);
    // A quick 504 is retried on the same server, as before.
    let fast = RetryPolicy { attempts: 3, slow_failure: Duration::from_secs(10), ..common::quick_retry() };
    let mock2 = Mock::new();
    mock2.serve("a", echo());
    mock2.fail_next("a", &[504]);
    let rpc = RpcClient::new(mock2.clone(), vec![Endpoint::new("a", "a").with_rate(1_000_000.0)], fast).unwrap();
    assert_eq!(rpc.call("echo", json!([4])).unwrap(), json!(4));
    assert_eq!((mock2.requests("a"), rpc.stats().retries), (2, 1));
}

/// rc.8: the servers work is shared out among: a healthy own node alone,
/// else every healthy server that has the method; a resting one is left
/// out while another can serve.
#[test]
fn healthy_servers_are_the_own_node_or_the_rested_mix() {
    let mock = Mock::new();
    for u in ["own", "a", "b"] {
        mock.serve(u, echo());
    }
    let eps = |own: bool| {
        let mut v =
            vec![Endpoint::new("a", "a").with_rate(1_000_000.0), Endpoint::new("b", "b").with_rate(1_000_000.0)];
        if own {
            v.insert(0, Endpoint::new("own", "own").with_rate(1_000_000.0).as_primary());
        }
        v
    };
    let rpc = RpcClient::new(mock.clone(), eps(true), common::quick_retry()).unwrap();
    assert_eq!(rpc.healthy("echo"), [0]);
    rpc.note_failure(0);
    let mut h = rpc.healthy("echo");
    h.sort();
    assert_eq!(h, [1, 2], "the own node rests; the mix takes over");
    let rpc = RpcClient::new(mock.clone(), eps(false), common::quick_retry()).unwrap();
    rpc.note_failure(1);
    assert_eq!(rpc.healthy("echo"), [0]);
    rpc.note_failure(0);
    assert_eq!(rpc.healthy("echo").len(), 1, "with every server resting, the first of the order");
}

/// B67: the mix keeps each server's own rate limit. Twelve workers send 90
/// calls over three servers allowed 50 calls a second each: no server is
/// sent its k-th call before k/50 s, and the three together finish well
/// before one server alone could.
#[test]
fn the_mix_keeps_each_servers_rate_limit() {
    let mock = Mock::new();
    for u in ["a", "b", "c"] {
        mock.serve(u, echo());
    }
    let endpoints = ["a", "b", "c"].iter().map(|u| Endpoint::new(*u, *u).with_rate(50.0)).collect();
    let start = Instant::now();
    let rpc = RpcClient::new(mock.clone(), endpoints, common::quick_retry()).unwrap();
    std::thread::scope(|s| {
        for w in 0..12 {
            let rpc = &rpc;
            s.spawn(move || {
                for i in 0..90 / 12 + usize::from(w < 90 % 12) {
                    rpc.call("echo", json!([i])).unwrap();
                }
            });
        }
    });
    let elapsed = start.elapsed();
    let times = mock.times.lock().unwrap().clone();
    assert_eq!(times.values().map(Vec::len).sum::<usize>(), 90);
    let cost = Duration::from_millis(20);
    for (url, mut t) in times {
        assert!(t.len() >= 10, "{url}: {} calls", t.len());
        t.sort();
        for (k, at) in t.iter().enumerate() {
            assert!(*at >= start + cost * k as u32 - Duration::from_millis(1), "{url}: call {k} too early");
        }
    }
    // One server alone would need 1.8 s.
    assert!(elapsed < Duration::from_millis(1_500), "{elapsed:?}");
}

/// Settings › Ethereum shows each server's live state (owner, rc.3: an
/// empty list under "Automatic: 4 public servers"): the client keeps each
/// server's last outcome, in its own words, and a cooldown.
#[test]
fn each_server_keeps_its_last_outcome_for_the_status_page() {
    let mock = Mock::new();
    mock.serve("a", echo());
    mock.serve("b", echo());
    let rpc = client(&mock, &["a", "b"]);
    assert!(!rpc.health(0).asked && rpc.health(0).last_error.is_none(), "not asked yet");
    mock.fail_next("a", &[403]);
    assert!(rpc.call_on(0, "echo", json!([1])).is_err());
    let a = rpc.health(0);
    assert!(a.asked && !a.cooling, "{a:?}");
    assert!(a.last_error.as_deref().is_some_and(|e| e.contains("HTTP 403")), "{a:?}");
    assert_eq!(rpc.call_on(1, "echo", json!([1])).unwrap(), json!(1));
    let b = rpc.health(1);
    assert!(b.asked && b.last_error.is_none() && b.failures == 0, "{b:?}");
    // A good answer clears it.
    assert_eq!(rpc.call_on(0, "echo", json!([2])).unwrap(), json!(2));
    assert!(rpc.health(0).last_error.is_none());
    // A failed check counts, without words of its own.
    rpc.note_failure(1);
    assert_eq!(rpc.health(1).failures, 1);
    // A cooldown is kept apart: the refusal to ask is not the server's.
    mock.fail_next_with_retry_after("a", 429, 3_600);
    let _ = rpc.call_on(0, "echo", json!([3]));
    let _ = rpc.call_on(0, "echo", json!([4]));
    let a = rpc.health(0);
    assert!(a.cooling && a.last_error.as_deref().is_some_and(|e| e.contains("Retry-After")), "{a:?}");
}
