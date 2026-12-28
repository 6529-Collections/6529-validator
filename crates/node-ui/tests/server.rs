//! The server over real sockets, against the fake node: the routes, the
//! Host check, the login link, CSRF and Origin, the bearer token, the
//! grant-page mode, the LAN bind and `run/api.json`.

use node_api::paths::ApiFile;
use node_api::status::{ControlCommand, CycleRecord, StatusSnapshot};
use node_api::DataDir;
use node_ui::fake::{FakeNode, Scenario, TODAY};
use node_ui::{start, start_sign_page, UiHandle, UiParams};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn raw(addr: SocketAddr, request: &str) -> Reply {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = vec![];
    s.read_to_end(&mut out).unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").expect("a whole answer") + 4;
    let head = String::from_utf8(out[..end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers = lines.filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_string(), v.to_string())).collect();
    Reply { status, headers, body: out[end..].to_vec() }
}

fn get(addr: SocketAddr, path: &str, extra: &str) -> Reply {
    raw(addr, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{extra}Connection: close\r\n\r\n", addr.port()))
}

/// The status of `GET path`, read as far as the server sent it, where the
/// answer may be the pool's 503. That answer is written on the accept
/// thread, which closes at once: when it ran before the request's bytes
/// arrived, they land on a closed socket and the server's system resets the
/// connection. The 503 and its end of stream were sent first and are read;
/// the reset then ends the read where the end of stream would (macOS
/// reports it there, which made `raw`'s `read_to_end` fail at random). A
/// read that times out is still a failure: the server left it hanging.
fn status_of(addr: SocketAddr, path: &str) -> u16 {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port());
    // The write can meet the reset too; the answer is read either way.
    let _ = s.write_all(request.as_bytes());
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe) => break,
            Err(e) => panic!("no answer from the server, left hanging: {e}"),
        }
    }
    let head = String::from_utf8_lossy(&out);
    let line = head.split("\r\n").next().unwrap_or_default();
    match line.split(' ').nth(1).and_then(|c| c.parse().ok()) {
        Some(code) if line.starts_with("HTTP/1.1 ") => code,
        _ => panic!("no status line in {} bytes: {head:?}", out.len()),
    }
}

fn post(addr: SocketAddr, path: &str, body: &str, extra: &str) -> Reply {
    raw(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            addr.port(),
            body.len()
        ),
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("node-ui-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn serve(name: &str, scenario: Scenario) -> (UiHandle, Arc<FakeNode>, PathBuf) {
    let dir = temp_dir(name);
    let fake = Arc::new(FakeNode::new(scenario));
    let h =
        start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: DataDir::new(&dir) }, fake.clone())
            .unwrap();
    (h, fake, dir)
}

/// Follows a login link: the session cookie and its CSRF token.
fn login(h: &UiHandle) -> (String, String) {
    let path = h.login_url.split_once(&h.local_addr.port().to_string()).unwrap().1;
    let r = get(h.local_addr, path, "");
    assert_eq!(r.status, 303);
    assert_eq!(r.header("Location"), Some("/"));
    let cookie = r.header("Set-Cookie").unwrap().to_string();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict") && cookie.contains("Path=/"));
    let pair = cookie.split(';').next().unwrap().to_string();
    let s = get(h.local_addr, "/api/v1/session", &format!("Cookie: {pair}\r\n"));
    let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap();
    assert_eq!(v["authenticated"], true);
    assert_eq!(v["admin"], true);
    (pair, v["csrf"].as_str().unwrap().to_string())
}

#[test]
fn the_page_and_its_assets_carry_the_policy() {
    let (h, _, dir) = serve("page", Scenario::Window);
    for path in node_ui::routes::PAGES.iter().copied().chain([
        "/certificate/20771",
        "/card/20771",
        "/chain/day/20771",
        "/awards/network/20771",
        "/chain/find",
        "/chain/block/50404",
        "/chain/block/0x1111111111111111111111111111111111111111111111111111111111111111",
        "/chain/tx/0x2222222222222222222222222222222222222222222222222222222222222222",
        "/chain/account/0x3333333333333333333333333333333333333333",
        "/chain/account/0x4444444444444444444444444444444444444444444444444444444444444444",
        "/asset/0x5555555555555555555555555555555555555555555555555555555555555555",
        "/asset/0x5555555555555555555555555555555555555555555555555555555555555555/send",
        "/asset/0x5555555555555555555555555555555555555555555555555555555555555555/mint",
        "/nft/collection/0x6666666666666666666666666666666666666666666666666666666666666666",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666/class",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666/accept",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666/send",
        "/nft/claim/0x6666666666666666666666666666666666666666666666666666666666666666",
        // one due result's own address on Waves, either case
        "/waves/0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1/settle",
        "/waves/0xD1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1D1/settle",
        // 0.31.7: Remove from this computer, for the account its address names
        "/keys/remove-account/0x5555555555555555555555555555555555555555",
    ]) {
        let r = get(h.local_addr, path, "");
        assert_eq!(r.status, 200, "{path}");
        assert!(r.header("Content-Type").unwrap().starts_with("text/html"));
        assert_eq!(r.header("Content-Security-Policy"), Some(node_ui::http::CSP));
        assert_eq!(r.header("X-Frame-Options"), Some("DENY"));
        assert!(r.text().contains("/assets/app.js"));
    }
    let js = get(h.local_addr, "/assets/app.js", "");
    assert_eq!(js.status, 200);
    assert!(js.header("Content-Type").unwrap().starts_with("text/javascript"));
    let tag = js.header("ETag").unwrap().to_string();
    let again = get(h.local_addr, "/assets/app.js", &format!("If-None-Match: {tag}\r\n"));
    assert_eq!(again.status, 304);
    assert!(again.body.is_empty());
    let font = get(h.local_addr, "/assets/fonts/Montserrat-Variable.woff2", "");
    assert_eq!(font.header("Content-Type"), Some("font/woff2"));
    // How TDH is computed: its own page, under the same policy, and no
    // other path gives it.
    let tdh = get(h.local_addr, node_ui::routes::TDH_PAGE, "");
    assert_eq!(tdh.status, 200);
    assert!(tdh.header("Content-Type").unwrap().starts_with("text/html"));
    assert_eq!(tdh.header("Content-Security-Policy"), Some(node_ui::http::CSP));
    assert!(tdh.text().contains("<h1>How TDH is computed</h1>") && tdh.text().contains("/assets/tdh.css"));
    assert!(!tdh.text().contains("/assets/app.js"));
    assert_eq!(get(h.local_addr, "/help/tdh/", "").status, 404);
    assert_eq!(get(h.local_addr, "/assets/tdh.css", "").header("Content-Type"), Some("text/css; charset=utf-8"));
    assert_eq!(get(h.local_addr, "/assets/nope.js", "").status, 404);
    assert_eq!(get(h.local_addr, "/assets/index.html", "").status, 404);
    assert_eq!(get(h.local_addr, "/nope", "").status, 404);
    assert_eq!(get(h.local_addr, "/certificate/abc", "").status, 404);
    assert_eq!(get(h.local_addr, "/chain/day/abc", "").status, 404);
    assert_eq!(get(h.local_addr, "/chain/day/", "").status, 404);
    // the block explorer's pages take a height, a 0x root, ID or account, nothing else
    for bad in [
        "/chain/block/",
        "/chain/block/12a",
        "/chain/block/0x11",
        "/chain/block/1234567890123456",
        "/chain/tx/50404",
        "/chain/tx/0x2222",
        "/chain/account/0x33",
        "/chain/account/3333333333333333333333333333333333333333",
        "/chain/find/x",
        "/asset/",
        "/asset/0x55",
        "/asset/0x5555555555555555555555555555555555555555555555555555555555555555/",
        "/asset/0x5555555555555555555555555555555555555555555555555555555555555555/fund",
        "/nft/",
        "/nft/work/0x66",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666/",
        "/nft/work/0x6666666666666666666666666666666666666666666666666666666666666666/buy",
        "/nft/collection/0x6666666666666666666666666666666666666666666666666666666666666666/send",
        "/nft/claim/",
        // the Waves screen and a due result's own address, nothing else
        "/waves/",
        "/waves/x",
        "/waves/x/settle",
        "/waves/0xd1/settle",
        "/waves/0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
        "/waves/0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1/settle/x",
        "/waves/0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1/settle",
        "/waves/d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1/settle",
        "/waves//settle",
        "/keys/remove-account/",
        "/keys/remove-account/0x55",
    ] {
        assert_eq!(get(h.local_addr, bad, "").status, 404, "{bad}");
    }
    assert_eq!(get(h.local_addr, "/card/", "").status, 404);
    assert_eq!(get(h.local_addr, "/awards/network/", "").status, 404);
    assert_eq!(get(h.local_addr, "/awards/network/x1", "").status, 404);
    assert_eq!(
        get(h.local_addr, "/assets/netawards.js", "").header("Content-Type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(post(h.local_addr, "/", "{}", "").status, 405);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The wallet's pages load fresh (/wallet itself opens the identity page at
/// its wallets): a reload, a bookmark,
/// and the links people send each other (`/wallet/join#…`,
/// `/wallet/pay#…`, whose part after "#" never reaches the node). No other
/// /wallet path is a page.
#[test]
fn the_wallets_pages_load_fresh_and_no_other_wallet_path() {
    const WALLET: [&str; 17] = [
        "/wallet",
        "/wallet/home",
        "/wallet/new",
        "/wallet/pay",
        "/wallet/request",
        "/wallet/lock",
        "/wallet/contact",
        "/wallet/limit",
        "/wallet/replace",
        "/wallet/stop",
        "/wallet/lost",
        "/wallet/help",
        "/wallet/devices",
        "/wallet/activity",
        "/wallet/check",
        "/wallet/protect",
        "/wallet/join",
    ];
    assert!(node_ui::nav::FORMER_TABS.contains(&"/wallet") && node_ui::nav::is_route("/wallet"));
    assert!(!node_ui::nav::TABS.iter().any(|t| t.route == "/wallet"));
    let listed: Vec<&str> = node_ui::routes::PAGES.iter().copied().filter(|p| p.starts_with("/wallet")).collect();
    assert_eq!(listed, WALLET, "the /wallet pages, in their order");
    let (h, _, dir) = serve("wallet-pages", Scenario::Window);
    for path in WALLET {
        assert!(node_ui::routes::is_page(path), "{path}");
        let r = get(h.local_addr, path, "");
        assert_eq!(r.status, 200, "{path}");
        assert!(r.header("Content-Type").unwrap().starts_with("text/html"), "{path}");
        assert_eq!(r.header("Content-Security-Policy"), Some(node_ui::http::CSP));
        assert!(r.text().contains("/assets/app.js"), "{path}");
    }
    for bad in ["/wallet/", "/wallet/x", "/wallet/pay/", "/wallet/pay/0x12", "/wallet/join/x", "/wallets", "/walletx"] {
        assert!(!node_ui::routes::is_page(bad), "{bad}");
        assert_eq!(get(h.local_addr, bad, "").status, 404, "{bad}");
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_foreign_host_is_refused() {
    let (h, _, dir) = serve("host", Scenario::Window);
    let a = h.local_addr;
    let r = raw(a, &format!("GET /api/v1/status HTTP/1.1\r\nHost: evil.example:{}\r\n\r\n", a.port()));
    assert_eq!(r.status, 421, "DNS rebinding");
    let r = raw(a, "GET /api/v1/status HTTP/1.1\r\n\r\n");
    assert_eq!(r.status, 400, "no Host");
    let r = raw(a, &format!("GET / HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", a.port()));
    assert_eq!(r.status, 200);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn reads_are_open_on_loopback() {
    let (h, _, dir) = serve("reads", Scenario::Window);
    let r = get(h.local_addr, "/api/v1/status", "");
    assert_eq!(r.status, 200);
    assert_eq!(r.header("Cache-Control"), Some("no-store"));
    let st: StatusSnapshot = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(st.today, TODAY);
    // A vote goes out as soon as it is signed (D161), so its times are no
    // secret: a page that can only look reads them too.
    let k = st.cycles[0].keys[0].clone();
    assert!(k.signed_unix.is_some() && k.published_unix.is_some(), "{k:?}");
    assert!(k.in_certificate);

    let (cookie, _) = login(&h);
    let st: StatusSnapshot =
        serde_json::from_slice(&get(h.local_addr, "/api/v1/status", &format!("Cookie: {cookie}\r\n")).body).unwrap();
    assert_eq!(st.cycles[0].keys[0], k, "the operator reads the same");

    let cycles = get(h.local_addr, &format!("/api/v1/cycles?from={}&to={TODAY}", TODAY - 9), "");
    let list: Vec<CycleRecord> = serde_json::from_slice(&cycles.body).unwrap();
    assert_eq!(list.len(), 10);
    assert!(list.iter().any(|r| r.keys.iter().any(|k| k.signed_unix.is_some())));
    assert_eq!(get(h.local_addr, &format!("/api/v1/cycles?from={}&to={TODAY}", TODAY - 64), "").status, 400);
    assert_eq!(get(h.local_addr, &format!("/api/v1/cycles?from={TODAY}&to={}", TODAY - 1), "").status, 400);
    assert_eq!(get(h.local_addr, "/api/v1/cycles?from=x", "").status, 400);
    let default: Vec<CycleRecord> = serde_json::from_slice(&get(h.local_addr, "/api/v1/cycles", "").body).unwrap();
    assert_eq!(default[0].day, TODAY);

    assert_eq!(get(h.local_addr, &format!("/api/v1/cycles/{TODAY}"), "").status, 200);
    assert_eq!(get(h.local_addr, "/api/v1/cycles/1", "").status, 404);
    assert_eq!(get(h.local_addr, "/api/v1/cycles/abc", "").status, 400);
    let certs = get(h.local_addr, &format!("/api/v1/certificates/{TODAY}"), "");
    let v: serde_json::Value = serde_json::from_slice(&certs.body).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    let ce = get(h.local_addr, &format!("/api/v1/certificates/{TODAY}?format=ce"), "");
    assert_eq!(ce.header("Content-Type"), Some("application/octet-stream"));
    assert!(ce.header("Content-Disposition").unwrap().contains(&format!("certificate-{TODAY}.ce")));
    assert!(!ce.body.is_empty());
    for path in ["/api/v1/keys", "/api/v1/network", "/api/v1/alerts", "/api/v1/session"] {
        assert_eq!(get(h.local_addr, path, "").status, 200, "{path}");
    }
    // The validator service's start, as it writes it (rc.7): null without
    // the file, so the page's poll is no error; the file's JSON with it;
    // null again for a file that isn't JSON.
    let progress = get(h.local_addr, "/api/v1/progress", "");
    assert_eq!((progress.status, progress.text().trim()), (200, "null"));
    std::fs::create_dir_all(dir.join("run")).unwrap();
    std::fs::write(
        dir.join("run").join("progress.json"),
        br#"{"version":1,"steps":[{"step":"tor","state":"running"}]}"#,
    )
    .unwrap();
    let p: serde_json::Value = serde_json::from_slice(&get(h.local_addr, "/api/v1/progress", "").body).unwrap();
    assert_eq!((p["version"].as_u64(), p["steps"][0]["step"].as_str()), (Some(1), Some("tor")));
    std::fs::write(dir.join("run").join("progress.json"), b"{half").unwrap();
    assert_eq!(get(h.local_addr, "/api/v1/progress", "").text().trim(), "null");
    assert_eq!(get(h.local_addr, "/api/v1/nope", "").status, 404);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn control_needs_the_bearer_or_a_session_with_csrf_and_origin() {
    let (h, fake, dir) = serve("control", Scenario::Window);
    let a = h.local_addr;
    let body = r#"{"command":"pause_signing"}"#;
    assert_eq!(post(a, "/api/v1/control", body, "").status, 401, "nobody");

    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let r = post(a, "/api/v1/control", body, &bearer);
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.text(), r#"{"reply":"ok"}"#);
    assert_eq!(fake.commands(), vec![ControlCommand::PauseSigning]);
    assert_eq!(post(a, "/api/v1/control", body, "Authorization: Bearer nope\r\n").status, 401);

    let (cookie, csrf) = login(&h);
    let origin = format!("Origin: http://127.0.0.1:{}\r\n", a.port());
    let c = format!("Cookie: {cookie}\r\n");
    assert_eq!(post(a, "/api/v1/control", body, &format!("{c}{origin}")).status, 403, "no CSRF token");
    assert_eq!(post(a, "/api/v1/control", body, &format!("{c}{origin}X-CSRF-Token: nope\r\n")).status, 403);
    let t = format!("X-CSRF-Token: {csrf}\r\n");
    assert_eq!(post(a, "/api/v1/control", body, &format!("{c}{t}")).status, 403, "no Origin");
    assert_eq!(post(a, "/api/v1/control", body, &format!("{c}{t}Origin: http://evil.example\r\n")).status, 403);
    let ok = post(a, "/api/v1/control", r#"{"command":"resume_signing"}"#, &format!("{c}{t}{origin}"));
    assert_eq!(ok.status, 200, "{}", ok.text());
    assert_eq!(fake.commands().len(), 2);
    // The updater's Go back: the app's admin token only, never a page's
    // session, whatever its CSRF token and Origin.
    let back = r#"{"command":"go_back_by_updater","to":"0.1.0-rc.26"}"#;
    let page = post(a, "/api/v1/control", back, &format!("{c}{t}{origin}"));
    assert_eq!(page.status, 403, "{}", page.text());
    assert!(page.text().contains("only the app asks the updater to go back"), "{}", page.text());
    assert_eq!(fake.commands().len(), 2, "nothing reached the node");
    post(a, "/api/v1/control", back, &bearer);
    assert_eq!(fake.commands().last(), Some(&ControlCommand::GoBackByUpdater { to: "0.1.0-rc.26".into() }));

    // Not JSON, not a command, the wrong type.
    let r = raw(
        a,
        &format!(
            "POST /api/v1/control HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{bearer}\r\n{body}",
            a.port(),
            body.len()
        ),
    );
    assert_eq!(r.status, 415);
    assert_eq!(post(a, "/api/v1/control", r#"{"command":"launch"}"#, &bearer).status, 400);
    let bad = post(
        a,
        "/api/v1/control",
        r#"{"command":"draft_grant","account":"0x12","auth_version":null,"keys":[]}"#,
        &bearer,
    );
    assert_eq!(bad.status, 400);
    assert!(bad.text().contains("error"));
    let refused = post(
        a,
        "/api/v1/control",
        r#"{"command":"submit_grant","account":"0x1","auth_version":1,"signature":"0x"}"#,
        &bearer,
    );
    assert_eq!(refused.status, 409);

    // Logging out ends the session.
    let out = post(a, "/api/v1/session/logout", "{}", &format!("{c}{t}{origin}"));
    assert_eq!(out.status, 200);
    assert!(out.header("Set-Cookie").unwrap().contains("Max-Age=0"));
    assert_eq!(post(a, "/api/v1/control", body, &format!("{c}{t}{origin}")).status, 401);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_login_link_works_once_and_the_cli_can_mint_another() {
    let (h, _, dir) = serve("login", Scenario::Window);
    let path = h.login_url.split_once(&h.local_addr.port().to_string()).unwrap().1.to_string();
    assert!(path.starts_with("/login?token="));
    let _ = login(&h);
    let again = get(h.local_addr, &path, "");
    assert_eq!(again.status, 303);
    assert_eq!(again.header("Location"), Some("/?login=refused"));
    assert!(again.header("Set-Cookie").is_none());

    assert_eq!(post(h.local_addr, "/api/v1/session/login-url", "{}", "").status, 401);
    let r = post(
        h.local_addr,
        "/api/v1/session/login-url",
        "{}",
        &format!("Authorization: Bearer {}\r\n", h.admin_token()),
    );
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let fresh = v["url"].as_str().unwrap();
    assert!(fresh.starts_with(&format!("http://127.0.0.1:{}/login?token=", h.local_addr.port())));
    let fresh_path = fresh.split_once(&h.local_addr.port().to_string()).unwrap().1;
    assert!(get(h.local_addr, fresh_path, "").header("Set-Cookie").is_some());
    assert!(h.new_login_url() != h.login_url);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// A signed-in page mints a one-time link for another browser itself, with
/// its CSRF token and its own Origin, as any control is checked (subjects
/// round 2: a phone or a second browser needed a terminal).
#[test]
fn a_signed_in_page_can_mint_a_link_for_another_browser() {
    let (h, _, dir) = serve("pagelink", Scenario::Window);
    let (cookie, csrf) = login(&h);
    let origin = format!("Origin: http://127.0.0.1:{}\r\n", h.local_addr.port());
    let none = post(h.local_addr, "/api/v1/session/login-url", "{}", &format!("Cookie: {cookie}\r\n{origin}"));
    assert_eq!(none.status, 403, "no CSRF token");
    let foreign = post(
        h.local_addr,
        "/api/v1/session/login-url",
        "{}",
        &format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://evil.example\r\n"),
    );
    assert_eq!(foreign.status, 403, "another page's Origin");
    let ok = post(
        h.local_addr,
        "/api/v1/session/login-url",
        "{}",
        &format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n{origin}"),
    );
    assert_eq!(ok.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
    let url = v["url"].as_str().unwrap();
    let path = url.split_once(&h.local_addr.port().to_string()).unwrap().1;
    assert!(get(h.local_addr, path, "").header("Set-Cookie").is_some(), "the link works once");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// B131: the Authorize step's Copy, a sign-in link for this computer made
/// on the press, pasted into a second browser whose address bar says
/// `localhost`, signs that browser in on the step itself: the Host and
/// Origin checks take its own address, the token leaves the address bar at
/// the redirect, the second browser can draft, the first keeps its
/// session, and a second use of the link fails. (Its 5 minutes and "this
/// computer only" are auth.rs's test; this test's requests come from
/// loopback.)
#[test]
fn the_steps_link_signs_in_a_second_browser() {
    let (h, _, dir) = serve("secondbrowser", Scenario::Window);
    let port = h.local_addr.port();
    let (cookie, csrf) = login(&h);
    let minted = post(
        h.local_addr,
        "/api/v1/session/login-url",
        r#"{"next":"/setup/authorize","local":true}"#,
        &format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{port}\r\n"),
    );
    assert_eq!(minted.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&minted.body).unwrap();
    let url = v["url"].as_str().unwrap();
    let path = url.split_once(&port.to_string()).unwrap().1.to_string();
    assert!(path.starts_with("/login?token=") && path.ends_with("&next=/setup/authorize"), "{path}");
    // The other browser, the link pasted into its address bar.
    let b = |req: &str| raw(h.local_addr, &format!("{req}Host: localhost:{port}\r\nConnection: close\r\n\r\n"));
    let r = b(&format!("GET {path} HTTP/1.1\r\nSec-Fetch-Site: none\r\n"));
    assert_eq!(r.status, 303);
    assert_eq!(r.header("Location"), Some("/setup/authorize"), "the token leaves the address bar");
    let other = r.header("Set-Cookie").unwrap().split(';').next().unwrap().to_string();
    assert_ne!(other, cookie);
    let s = b(&format!("GET /api/v1/session HTTP/1.1\r\nCookie: {other}\r\n"));
    let sv: serde_json::Value = serde_json::from_slice(&s.body).unwrap();
    assert_eq!((sv["admin"].as_bool(), sv["app"].as_bool()), (Some(true), Some(false)));
    let other_csrf = sv["csrf"].as_str().unwrap().to_string();
    let body = r#"{"command":"draft_grant","account":"0x7a3f00000000000000000000000000000000c91e","auth_version":null,"keys":[]}"#;
    let draft = raw(
        h.local_addr,
        &format!(
            "POST /api/v1/control HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCookie: {other}\r\nX-CSRF-Token: {other_csrf}\r\nOrigin: http://localhost:{port}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(draft.status, 200, "{}", draft.text());
    // The first browser keeps its own session.
    let first = get(h.local_addr, "/api/v1/session", &format!("Cookie: {cookie}\r\n"));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&first.body).unwrap()["admin"], true);
    // The link works once.
    let again = b(&format!("GET {path} HTTP/1.1\r\nSec-Fetch-Site: none\r\n"));
    assert_eq!(again.status, 303);
    assert_eq!(again.header("Location"), Some("/setup/authorize?login=refused"));
    assert!(again.header("Set-Cookie").is_none());
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// "Shown once" holds on every browser: the page tells the node the moment
/// it showed, the session says it back, and it survives a restart (judges
/// round 2: the seen day lived in one browser's storage).
#[test]
fn the_moment_seen_is_kept_by_the_node() {
    let dir = temp_dir("moment");
    let today = Scenario::Final.today();
    let serve_at = |dir: &PathBuf| {
        let fake = Arc::new(FakeNode::new(Scenario::Final));
        start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: DataDir::new(dir) }, fake).unwrap()
    };
    let session = |h: &UiHandle| -> serde_json::Value {
        serde_json::from_slice(&get(h.local_addr, "/api/v1/session", "").body).unwrap()
    };
    {
        let h = serve_at(&dir);
        assert!(session(&h)["moment_seen"].is_null());
        let body = format!("{{\"moment_seen\":{}}}", today - 1);
        assert_eq!(post(h.local_addr, "/api/v1/ui", &body, "").status, 401, "a page that can only look");
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        assert_eq!(post(h.local_addr, "/api/v1/ui", &body, &auth).status, 200);
        let future = format!("{{\"moment_seen\":{}}}", today + 5);
        assert_eq!(post(h.local_addr, "/api/v1/ui", &future, &auth).status, 400, "never a day not reached");
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"other\":1}", &auth).status, 400);
        assert_eq!(session(&h)["moment_seen"], today - 1);
        // B147: the theme too, the device's until chosen, never a made-up one
        assert!(session(&h)["theme"].is_null());
        assert_eq!(
            post(h.local_addr, "/api/v1/ui", "{\"theme\":\"dark\"}", "").status,
            401,
            "a page that can only look"
        );
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"theme\":\"pink\"}", &auth).status, 400);
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"theme\":\"dark\"}", &auth).status, 200);
        assert_eq!(session(&h)["theme"], "dark");
        let choice = r#"{"language":"ar"}"#;
        assert_eq!(post(h.local_addr, "/api/v1/ui", choice, "").status, 401);
        assert_eq!(post(h.local_addr, "/api/v1/ui", r#"{"language":"unknown"}"#, &auth).status, 400);
        assert_eq!(post(h.local_addr, "/api/v1/ui", choice, &auth).status, 200);
        assert!(session(&h).get("language").is_none());
    }
    // a restart keeps both, and "device" clears the theme
    let h = serve_at(&dir);
    assert_eq!(session(&h)["moment_seen"], today - 1);
    assert_eq!(session(&h)["theme"], "dark");
    {
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"theme\":\"device\"}", &auth).status, 200);
        assert!(session(&h)["theme"].is_null());
        let saved = || {
            let response = get(h.local_addr, "/api/v1/session", &format!("Cookie: {cookie}\r\n"));
            serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()
        };
        assert_eq!(saved()["language"], "ar");
        assert_eq!(post(h.local_addr, "/api/v1/ui", r#"{"language":"auto"}"#, &auth).status, 200);
        assert!(saved().get("language").is_none());
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

fn signed_in_state(h: &UiHandle) -> serde_json::Value {
    let auth = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let reply = get(h.local_addr, "/api/v1/session", &auth);
    assert_eq!(reply.status, 200);
    serde_json::from_slice(&reply.body).unwrap()
}

/// rc.20: Keys' names are kept by the node, like the theme, so the app's
/// window (a private webview, which keeps no storage) has them again when
/// it opens. A page that can only look can't read or change them;
/// a restart keeps them; only a key's code and a short plain name are
/// taken.
#[test]
fn key_names_are_kept_by_the_node() {
    let dir = temp_dir("keynames");
    let serve_at = |dir: &PathBuf| {
        let fake = Arc::new(FakeNode::new(Scenario::Final));
        start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: DataDir::new(dir) }, fake).unwrap()
    };
    let name = |code: &str, n: &str| format!("{{\"key_name\":{{\"code\":\"{code}\",\"name\":\"{n}\"}}}}");
    {
        let h = serve_at(&dir);
        assert_eq!(signed_in_state(&h)["key_names"], serde_json::json!({}), "none yet");
        assert_eq!(
            post(h.local_addr, "/api/v1/ui", &name("9f3a2c71", "Office PC"), "").status,
            401,
            "a page that can only look"
        );
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        let r = post(h.local_addr, "/api/v1/ui", &name("9f3a2c71", " Office PC "), &auth);
        assert_eq!(r.status, 200);
        let kept: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(kept["key_names"]["9f3a2c71"], "Office PC", "the answer carries the names");
        assert_eq!(post(h.local_addr, "/api/v1/ui", &name("0badc0de", "Old laptop"), &auth).status, 200);
        // the last one's JSON escape (\u0007) arrives as a control character
        for bad in [
            name("9F3A2C71", "x"),
            name("9f3a2c7", "x"),
            name("9f3a2c71", &"x".repeat(41)),
            name("9f3a2c71", r"a\u0007b"),
        ] {
            assert_eq!(post(h.local_addr, "/api/v1/ui", &bad, &auth).status, 400, "{bad}");
        }
        assert_eq!(
            post(h.local_addr, "/api/v1/ui", "{\"key_name\":{\"code\":\"9f3a2c71\",\"x\":1}}", &auth).status,
            400
        );
        assert_eq!(
            signed_in_state(&h)["key_names"],
            serde_json::json!({ "9f3a2c71": "Office PC", "0badc0de": "Old laptop" })
        );
    }
    // a restart keeps them, and a null name forgets one
    let h = serve_at(&dir);
    assert_eq!(signed_in_state(&h)["key_names"]["9f3a2c71"], "Office PC");
    {
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        let forget = "{\"key_name\":{\"code\":\"0badc0de\",\"name\":null}}";
        assert_eq!(post(h.local_addr, "/api/v1/ui", forget, &auth).status, 200);
        assert_eq!(signed_in_state(&h)["key_names"], serde_json::json!({ "9f3a2c71": "Office PC" }));
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// Rule version 9: the 6529 wallet's record is kept by the node, so
/// another signed-in browser finds the holder's wallets; a page that can
/// only look can't read or change it; a restart keeps it; null forgets it; only an
/// object of at most 32 KiB is taken.
#[test]
fn the_wallets_record_is_kept_by_the_node() {
    let dir = temp_dir("uiwallets");
    let serve_at = |dir: &PathBuf| {
        let fake = Arc::new(FakeNode::new(Scenario::Final));
        start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: DataDir::new(dir) }, fake).unwrap()
    };
    const W: &str = "0x5eed000000000000000000000000000000000001";
    let code = serde_json::json!({ "keyType": 5, "keyAddress": "0x00000000000000000000000000000000000000b1" });
    let rec = serde_json::json!({ "wallets": [{ "address": W, "handle": "mine", "signers": [code] }] });
    let body = serde_json::json!({ "wallets": rec }).to_string();
    {
        let h = serve_at(&dir);
        assert!(signed_in_state(&h)["wallets"].is_null(), "none yet");
        assert_eq!(post(h.local_addr, "/api/v1/ui", &body, "").status, 401, "a page that can only look");
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        let r = post(h.local_addr, "/api/v1/ui", &body, &auth);
        assert_eq!(r.status, 200, "{}", r.text());
        let kept: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(kept["wallets"], rec, "the answer carries it");
        assert_eq!(signed_in_state(&h)["wallets"], rec);
        let big = serde_json::json!({ "wallets": { "wallets": [{ "label": "x".repeat(40 * 1024) }] } }).to_string();
        // the record's one shape (memory.rs): a wallet's activity is the
        // browser's to keep, never the node's
        let extra = serde_json::json!({ "wallets": { "wallets": [{ "address": W, "activity": [] }] } }).to_string();
        let shapes = ["{\"wallets\":[1]}", "{\"wallets\":\"x\"}", "{\"wallets\":{},\"x\":1}"];
        for bad in shapes.into_iter().chain([big.as_str(), extra.as_str()]) {
            assert_eq!(post(h.local_addr, "/api/v1/ui", bad, &auth).status, 400, "{}", &bad[..bad.len().min(40)]);
        }
        assert_eq!(signed_in_state(&h)["wallets"], rec, "left as it was");
        // The family pack: a record for an identity this computer doesn't
        // sign for is refused, and the first's stays as it was.
        let other =
            serde_json::json!({ "wallets": rec, "identity": "0x00000000000000000000000000000000000000e2" }).to_string();
        assert_eq!(post(h.local_addr, "/api/v1/ui", &other, &auth).status, 400);
        assert_eq!(signed_in_state(&h)["wallets"], rec, "left as it was");
        assert!(signed_in_state(&h)["identity_wallets"].is_null(), "none kept for another identity");
    }
    // The family pack: another identity's record, as the node keeps it,
    // comes back in the session apart from the first's.
    let second = "0x00000000000000000000000000000000000000e2";
    let code2 = serde_json::json!({ "keyType": 5, "keyAddress": "0x00000000000000000000000000000000000000b2" });
    let w2 = "0x5eed000000000000000000000000000000000002";
    let rec2 = serde_json::json!({ "wallets": [{ "address": w2, "handle": "second", "signers": [code2] }] });
    node_ui::memory::UiMemory::open(Some(dir.join("ui").join("state.json")))
        .set_identity_wallets("0x00000000000000000000000000000000000000E2", Some(rec2.clone()))
        .expect("the second's");
    // a restart keeps it, and null forgets it
    let h = serve_at(&dir);
    assert_eq!(signed_in_state(&h)["wallets"], rec);
    assert_eq!(
        signed_in_state(&h)["identity_wallets"],
        serde_json::json!({ second: rec2 }),
        "the second's, by its address"
    );
    {
        let (cookie, csrf) = login(&h);
        let auth =
            format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"wallets\":null}", &auth).status, 200);
        assert!(signed_in_state(&h)["wallets"].is_null());
        assert_eq!(signed_in_state(&h)["identity_wallets"][second], rec2, "forgetting the first's leaves the second's");
        // the other changes still work, and leave no record behind
        assert_eq!(post(h.local_addr, "/api/v1/ui", "{\"theme\":\"dark\"}", &auth).status, 200);
        assert!(signed_in_state(&h)["wallets"].is_null());
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The family pack: the first identity's wallets go by their owner, not by
/// its place. Two identities keep their own records; Remove the first, and
/// the one left reads its own and nothing of the first's, which is kept
/// under its address; its next save stays its own; the first made first
/// again (the node's remember) reads its own again.
#[test]
fn removing_the_first_identity_leaves_the_other_its_own_wallets() {
    const E1: &str = "0x00000000000000000000000000000000000000e1";
    const E2: &str = "0x00000000000000000000000000000000000000e2";
    let (h, fake, dir) = serve("uiwalletsowner", Scenario::Final);
    fake.set_identities(Some(vec![E1.into(), E2.into()]));
    let session = || signed_in_state(&h);
    let rec = |w: &str, handle: &str, label: &str| {
        serde_json::json!({ "wallets": [{ "address": w, "handle": handle,
            "signers": [{ "keyType": 5, "keyAddress": "0x00000000000000000000000000000000000000b1", "label": label }] }] })
    };
    let first = rec("0x5eed000000000000000000000000000000000001", "firstone", "First's code");
    let second = rec("0x5eed000000000000000000000000000000000002", "secondone", "Second's code");
    let (cookie, csrf) = login(&h);
    let auth =
        format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", h.local_addr.port());
    let keep = |id: Option<&str>, r: &serde_json::Value| {
        let body = match id {
            Some(id) => serde_json::json!({ "wallets": r, "identity": id }),
            None => serde_json::json!({ "wallets": r }),
        };
        let a = post(h.local_addr, "/api/v1/ui", &body.to_string(), &auth);
        assert_eq!(a.status, 200, "{}", a.text());
    };
    keep(Some(E1), &first);
    keep(Some(E2), &second);
    let s = session();
    assert_eq!((&s["wallets"], &s["wallets_owner"]), (&first, &serde_json::json!(E1)));
    assert_eq!(s["identity_wallets"], serde_json::json!({ E2: second }));
    // Remove the first: the second is the one left (its own account, no list)
    fake.set_identities(Some(vec![E2.into()]));
    let s = session();
    assert_eq!((&s["wallets"], &s["wallets_owner"]), (&second, &serde_json::json!(E2)), "the one left reads its own");
    assert_eq!(s["identity_wallets"], serde_json::json!({ E1: first }), "the first's kept under its address");
    let words = s["wallets"].to_string();
    assert!(!words.contains("firstone") && !words.contains("First's code"), "nothing of the first's: {words}");
    // its next save, with or without naming it, stays its own
    let mut changed = second.clone();
    changed["wallets"][0]["handle"] = serde_json::json!("secondtwo");
    keep(None, &changed);
    let s = session();
    assert_eq!((&s["wallets"], &s["identity_wallets"][E1]), (&changed, &first));
    keep(Some(E2), &changed);
    assert!(
        post(h.local_addr, "/api/v1/ui", &serde_json::json!({ "wallets": first, "identity": E1 }).to_string(), &auth)
            .status
            == 400,
        "the removed one isn't here"
    );
    // the node makes the first first again: each reads its own
    fake.set_identities(Some(vec![E1.into(), E2.into()]));
    let s = session();
    assert_eq!((&s["wallets"], &s["wallets_owner"]), (&first, &serde_json::json!(E1)));
    assert_eq!(s["identity_wallets"], serde_json::json!({ E2: changed }));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// rc.20: the page carries the build its files are from, the session says
/// the build now served, and a browser holding the page from another
/// build is never told "not modified".
#[test]
fn the_page_is_stamped_with_its_build() {
    let (h, _, dir) = serve("build", Scenario::Window);
    let build = node_ui::assets::page_build();
    assert!(
        build.starts_with(&format!("{}+", node_api::RELEASE)) && build.len() > node_api::RELEASE.len() + 8,
        "{build}"
    );
    let page = get(h.local_addr, "/", "");
    assert_eq!(page.status, 200);
    assert!(page.text().contains(&format!("<html data-build=\"{build}\" lang=\"en\"")), "{}", page.text());
    let session: serde_json::Value = serde_json::from_slice(&get(h.local_addr, "/api/v1/session", "").body).unwrap();
    assert_eq!(session["page_build"], build);
    // the page's own tag answers 304; index.html's raw tag, which an
    // unchanged index.html from another build would carry, gets the page
    let tag = page.header("ETag").unwrap().to_string();
    assert_eq!(get(h.local_addr, "/keys", &format!("If-None-Match: {tag}\r\n")).status, 304);
    let raw = node_ui::assets::etag(node_ui::assets::get("index.html").unwrap());
    assert_ne!(raw, tag);
    let again = get(h.local_addr, "/keys", &format!("If-None-Match: {raw}\r\n"));
    assert_eq!(again.status, 200);
    assert!(again.text().contains(build));
    // a page that doesn't exist is the stamped page too
    let missing = get(h.local_addr, "/nope", "");
    assert_eq!(missing.status, 404);
    assert!(missing.text().contains(build));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The security review's Low "Login lockout": any web page could shut the
/// holder out with five cross-site `GET /login?token=x`. Cross-site tries
/// are now ignored without touching the tokens, and there is no lockout.
#[test]
fn cross_site_login_tries_are_ignored_and_never_lock_the_holder_out() {
    let (h, _, dir) = serve("crosssite", Scenario::Window);
    let a = h.local_addr;
    for _ in 0..5 {
        let r = get(
            a,
            "/login?token=x",
            "Sec-Fetch-Site: cross-site
",
        );
        assert_eq!(r.status, 303);
        assert_eq!(r.header("Location"), Some("/?login=elsewhere"));
        assert!(r.header("Set-Cookie").is_none());
    }
    // Even the right link, followed from another site, is not used up.
    let path = h.login_url.split_once(&a.port().to_string()).unwrap().1.to_string();
    let r = get(
        a,
        &path,
        "Sec-Fetch-Site: cross-site
",
    );
    assert_eq!(r.header("Location"), Some("/?login=elsewhere"));
    for _ in 0..20 {
        assert_eq!(
            get(
                a,
                "/login?token=x",
                "Sec-Fetch-Site: none
"
            )
            .header("Location"),
            Some("/?login=refused")
        );
    }
    // Opened from the terminal (Sec-Fetch-Site: none), it works.
    let r = get(
        a,
        &path,
        "Sec-Fetch-Site: none
",
    );
    assert_eq!(r.header("Location"), Some("/"));
    assert!(r.header("Set-Cookie").is_some());
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// UI-SPEC A3, A4: the machine and the account, with 404 for a node that
/// knows nothing.
/// Release notes (docs/releases-feed.md section 9): the releases and their
/// notes are a read; closing What's new is a change, for a page that can.
#[test]
fn the_releases_route_and_closing_whats_new() {
    let (h, _, dir) = serve("releases", Scenario::UpdateAvailable);
    let a = h.local_addr;
    let r = get(a, "/api/v1/releases", "");
    assert_eq!(r.status, 200, "{}", r.text());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let rels = v["releases"].as_array().unwrap();
    assert_eq!(rels[0]["version"], node_ui::fake::NEXT_VERSION);
    assert_eq!((rels[0]["newer"].as_bool(), rels[0]["full"].as_str()), (Some(true), Some("HELD")));
    assert_eq!(rels[1]["newer"].as_bool(), Some(false));
    assert!(rels[0]["text"].as_str().unwrap().starts_with("# 6529 validator"));
    let body = format!("{{\"command\":\"whats_new_seen\",\"version\":\"{}\"}}", node_ui::fake::NEXT_VERSION);
    assert_eq!(post(a, "/api/v1/control", &body, "").status, 401, "a page that can only look");
    let (cookie, csrf) = login(&h);
    let auth = format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", a.port());
    let r = post(a, "/api/v1/control", &body, &auth);
    assert_eq!(r.status, 200, "{}", r.text());
    let reply: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(reply["update"].is_object(), "{reply}");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// Automatic updates (docs/releases-feed.md section 10): Settings' switch
/// is `configure` with `update_auto`, in effect at once, and closing
/// Today's line is `auto_result_seen` with its `at_unix`; both changes,
/// for a page that can.
#[test]
fn the_automatic_updates_switch_and_closing_its_line() {
    let (h, _, dir) = serve("auto", Scenario::UpdateAuto);
    let a = h.local_addr;
    let status = || -> serde_json::Value { serde_json::from_slice(&get(a, "/api/v1/status", "").body).unwrap() };
    let auto = status()["update"]["auto"].clone();
    assert_eq!((auto["on"].as_bool(), auto["state"].as_str()), (Some(true), Some("IDLE")), "{auto}");
    let at = auto["last"]["at_unix"].as_u64().unwrap();
    assert_eq!(auto["last"]["outcome"], "UPDATED");
    assert_eq!(auto["last"]["line"], format!("Updated to {}.", node_ui::fake::CURRENT_VERSION));
    let setup: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/setup", "").body).unwrap();
    assert!(setup["configurable"].as_array().unwrap().iter().any(|f| f == "update_auto"), "{setup}");

    let off = r#"{"command":"configure","update_auto":false}"#;
    let seen = format!("{{\"command\":\"auto_result_seen\",\"at_unix\":{at}}}");
    assert_eq!(post(a, "/api/v1/control", off, "").status, 401, "a page that can only look");
    assert_eq!(post(a, "/api/v1/control", &seen, "").status, 401);
    let (cookie, csrf) = login(&h);
    let auth = format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\nOrigin: http://127.0.0.1:{}\r\n", a.port());

    // Off: no restart, and the status says so at once.
    let r = post(a, "/api/v1/control", off, &auth);
    assert_eq!(r.status, 200, "{}", r.text());
    let reply: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((reply["reply"].as_str(), reply["restart"].as_bool()), (Some("configured"), Some(false)), "{reply}");
    let auto = status()["update"]["auto"].clone();
    assert_eq!((auto["on"].as_bool(), auto["state"].as_str()), (Some(false), Some("OFF")), "{auto}");
    let r = post(a, "/api/v1/control", r#"{"command":"configure","update_auto":true}"#, &auth);
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(status()["update"]["auto"]["on"], true);

    // The line closed: the reply's view and the status no longer carry it.
    let r = post(a, "/api/v1/control", &seen, &auth);
    assert_eq!(r.status, 200, "{}", r.text());
    let reply: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(reply["reply"], "update", "{reply}");
    assert!(reply["update"]["auto"]["last"].is_null(), "{reply}");
    assert!(status()["update"]["auto"]["last"].is_null());
    // What's new, shown beside it, closes on its own.
    assert_eq!(status()["update"]["whats_new"]["version"], node_ui::fake::CURRENT_VERSION);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_setup_and_account_routes() {
    let (h, _, dir) = serve("setup", Scenario::Welcome);
    let a = h.local_addr;
    let s: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/setup", "").body).unwrap();
    assert_eq!(s["os"], "macos");
    assert_eq!(s["detected_mode"], "home");
    let acct = get(a, &format!("/api/v1/account/{}", node_ui::fake::ACCOUNT.to_uppercase().replace("0X", "0x")), "");
    assert_eq!(acct.status, 200, "{}", acct.text());
    let v: serde_json::Value = serde_json::from_slice(&acct.body).unwrap();
    // As the node: before its own history it knows only the wallet asked
    // about (node/src/api.rs account_view; language round 2).
    assert_eq!(v["wallets"].as_array().unwrap().len(), 1);
    assert_eq!(v["tdh_state"], "UNKNOWN");
    assert_eq!(get(a, "/api/v1/account/0x0000000000000000000000000000000000000001", "").status, 404);
    // The page's own ask: nothing known is an answer, not a console error.
    let none = get(a, "/api/v1/account/0x0000000000000000000000000000000000000001?missing=null", "");
    assert_eq!((none.status, none.text().trim()), (200, "null"));
    assert_eq!(get(a, "/api/v1/account/0x12?missing=null", "").status, 400);
    assert_eq!(get(a, "/api/v1/account/0x12", "").status, 400);
    assert_eq!(get(a, "/api/v1/account/../status", "").status, 400);
    let session: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/session", "").body).unwrap();
    // The retired shield's seat seed is neither sent nor made.
    assert!(session.get("seat_seed").is_none(), "{session}");
    assert!(!dir.join("ui").join("seat-seed").exists());
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_api_file_is_written_and_removed() {
    let (h, _, dir) = serve("apifile", Scenario::Window);
    let file = DataDir::new(&dir).api_file();
    let f: ApiFile = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(f.url, format!("http://{}", h.local_addr));
    assert_eq!(f.token, h.admin_token());
    assert_eq!(f.pid, std::process::id());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    h.stop();
    assert!(!file.exists(), "removed on stop");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_grant_page_only_drafts_and_submits() {
    let fake = Arc::new(FakeNode::new(Scenario::Window));
    let h = start_sign_page("127.0.0.1:0".parse().unwrap(), fake.clone()).unwrap();
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    assert_eq!(get(a, "/grant", "").status, 200);
    assert_eq!(get(a, "/api/v1/keys", "").status, 200);
    assert_eq!(get(a, "/api/v1/setup", "").status, 200);
    assert_eq!(get(a, &format!("/api/v1/account/{}", node_ui::fake::ACCOUNT), "").status, 200);
    assert_eq!(get(a, "/api/v1/status", "").status, 404);
    let s: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/session", "").body).unwrap();
    assert_eq!(s["mode"], "sign_page");
    // rc.20: the grant page keeps no key names, and says its page's build
    assert!(s["key_names"].is_null());
    assert_eq!(s["page_build"], node_ui::assets::page_build());
    let name = r#"{"key_name":{"code":"9f3a2c71","name":"Office PC"}}"#;
    assert_eq!(post(a, "/api/v1/ui", name, &bearer).status, 404);
    assert_eq!(post(a, "/api/v1/control", r#"{"command":"pause_signing"}"#, &bearer).status, 403);
    let draft = format!(
        r#"{{"command":"draft_grant","account":"{}","auth_version":null,"keys":[["{}",1]]}}"#,
        node_ui::fake::ACCOUNT,
        node_ui::fake::KEY
    );
    let r = post(a, "/api/v1/control", &draft, &bearer);
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().contains("typed_data"));
    // Without a session: the link to open is the sign page's own, never
    // the one validator run printed (truth round 3).
    let r = post(a, "/api/v1/control", &draft, "");
    assert_eq!(r.status, 401, "{}", r.text());
    assert!(r.text().contains("validator grant sign-page printed"), "{}", r.text());
    let path = h.login_url.split_once(&a.port().to_string()).unwrap().1;
    assert_eq!(get(a, path, "").header("Location"), Some("/grant"));
}

/// 0.30: on Access's bind on every interface (0.0.0.0), another device's
/// link is at the home-network address Settings › Access shows, never
/// 127.0.0.1: the page's and `validator run`'s second line alike, and it
/// signs in once there. A computer with no such address gets none, and the
/// page is told why.
#[test]
fn on_every_interface_another_devices_link_is_at_the_home_network_address() {
    let fake = Arc::new(FakeNode::new(Scenario::Window));
    let dir = temp_dir("lanlinks");
    let h = start(UiParams { bind: "0.0.0.0:0".parse().unwrap(), lan: true, data: DataDir::new(&dir) }, fake).unwrap();
    let a: SocketAddr = format!("127.0.0.1:{}", h.local_addr.port()).parse().unwrap();
    assert!(h.login_url.starts_with(&format!("http://127.0.0.1:{}/login?token=", a.port())), "this computer's link");
    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let s: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/session", &bearer).body).unwrap();
    let r = post(a, "/api/v1/session/login-url", r#"{"device":"other"}"#, &bearer);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let startup = h.new_network_login_url();
    if let Some(at) = s["lan_at"].as_str() {
        assert_eq!(r.status, 200, "{}", r.text());
        let url = v["url"].as_str().unwrap();
        assert!(url.starts_with(&format!("http://{at}/login?token=")), "{url}");
        assert!(!url.starts_with("http://127.") && !url.starts_with("http://[::1]"), "{url}");
        let startup = startup.expect("validator run's line for another device");
        assert!(startup.starts_with(&format!("http://{at}/login?token=")), "{startup}");
        // it signs in once, by the address it names
        let path = url.split_once(at).unwrap().1;
        let open = || raw(a, &format!("GET {path} HTTP/1.1\r\nHost: {at}\r\n\r\n"));
        assert!(open().header("Set-Cookie").is_some(), "signs in");
        assert!(open().header("Set-Cookie").is_none(), "once");
    } else {
        assert_eq!(r.status, 409, "{}", r.text());
        assert_eq!(v["error"], serde_json::json!(node_ui::routes::OTHER_DEVICE_NO_ADDRESS));
        assert_eq!(startup, None);
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_lan_bind_needs_ui_lan_and_a_session_for_reads() {
    let fake = Arc::new(FakeNode::new(Scenario::Window));
    let dir = temp_dir("lan");
    let refused =
        start(UiParams { bind: "0.0.0.0:0".parse().unwrap(), lan: false, data: DataDir::new(&dir) }, fake.clone());
    assert!(refused.is_err());
    let h = start(UiParams { bind: "0.0.0.0:0".parse().unwrap(), lan: true, data: DataDir::new(&dir) }, fake).unwrap();
    let a: SocketAddr = format!("127.0.0.1:{}", h.local_addr.port()).parse().unwrap();
    assert_eq!(get(a, "/api/v1/status", "").status, 401);
    let s: serde_json::Value = serde_json::from_slice(&get(a, "/api/v1/session", "").body).unwrap();
    assert_eq!(s["reads"], false);
    assert_eq!(s["lan"], true);
    // rc.20: key names only to a caller that may read; the build to all,
    // so a page that can only look still sees an update
    assert!(s["key_names"].is_null());
    assert!(s["lan_at"].is_null(), "where it answers, only to a caller that may read");
    assert_eq!(s["page_build"], node_ui::assets::page_build());
    // A LAN address by IP passes the Host check; a name never does.
    let r = raw(a, &format!("GET /api/v1/session HTTP/1.1\r\nHost: 192.0.2.5:{}\r\n\r\n", a.port()));
    assert_eq!(r.status, 200);
    let r = raw(a, &format!("GET /api/v1/session HTTP/1.1\r\nHost: pi.example:{}\r\n\r\n", a.port()));
    assert_eq!(r.status, 421);
    let path = h.login_url.split_once(&a.port().to_string()).unwrap().1;
    let cookie = get(a, path, "").header("Set-Cookie").unwrap().split(';').next().unwrap().to_string();
    assert_eq!(get(a, "/api/v1/status", &format!("Cookie: {cookie}\r\n")).status, 200);
    let s: serde_json::Value =
        serde_json::from_slice(&get(a, "/api/v1/session", &format!("Cookie: {cookie}\r\n")).body).unwrap();
    assert_eq!(s["key_names"], serde_json::json!({}), "signed in, it may read them");
    // Settings › Access: where it answers, when this computer has a private
    // or local address toward the internet, with the page's port.
    if let Some(at) = s["lan_at"].as_str() {
        let at: SocketAddr = at.parse().unwrap();
        assert!(node_ui::lan::allowed(at.ip()) && !at.ip().is_loopback(), "{at}");
        assert_eq!(at.port(), a.port());
    } else {
        assert!(s["lan_at"].is_null(), "{s}");
    }
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The conformance audit's C15.6 defect: after a refused request the
/// server read the rest away at 500 ms per read with no overall deadline,
/// so a client trickling a byte every 400 ms held the thread for hours (64
/// of them and the CLI's API answered 503). Now the drain ends within
/// `DRAIN_DEADLINE`.
#[test]
fn a_trickling_client_cannot_hold_a_thread() {
    let (h, _, dir) = serve("trickle", Scenario::Window);
    let a = h.local_addr;
    let mut s = TcpStream::connect(a).unwrap();
    // Refused at once: a body over the limit.
    s.write_all(
        format!(
            "POST /api/v1/control HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            a.port(),
            node_ui::http::MAX_BODY * 4
        )
        .as_bytes(),
    )
    .unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 4096];
    let mut closed = false;
    while started.elapsed() < Duration::from_secs(8) {
        // A byte every 300 ms: under the old per-read timeout, forever.
        if s.write_all(b"x").is_err() {
            closed = true;
            break;
        }
        if let Ok(0) = s.read(&mut buf) {
            closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(closed, "the server let go of a trickling client");
    assert!(
        started.elapsed() < node_ui::http::DRAIN_DEADLINE + Duration::from_secs(3),
        "within the drain deadline: {:?}",
        started.elapsed()
    );
    // Meanwhile others are served.
    assert_eq!(get(a, "/api/v1/session", "").status, 200);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// Conformance C15.6 / item 13: a crowd of slow clients cannot hold the UI.
/// The pool is bounded (64 connections, `MAX_ACTIVE`; one more is answered
/// 503 at once, never left hanging), and every connection is cut at its
/// read deadline however its bytes trickle, so the threads come back and
/// the next request is served. The 64 is written out, so a bound raised or
/// removed fails here.
#[test]
fn a_crowd_of_slow_clients_is_bounded_and_let_go() {
    let (h, _, dir) = serve("crowd", Scenario::Window);
    let a = h.local_addr;
    let started = std::time::Instant::now();
    let head = format!("GET /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n", a.port());
    let mut held = Vec::new();
    for i in 0..64 {
        let mut s = TcpStream::connect(a).unwrap();
        // Half send part of a head and stop; half send nothing at all.
        if i % 2 == 0 {
            s.write_all(&head.as_bytes()[..10]).unwrap();
        }
        held.push(s);
    }
    // One more trickles a byte every 300 ms, past every deadline.
    let trickler = std::thread::spawn(move || {
        let mut s = TcpStream::connect(a).unwrap();
        let mut sent = 0;
        while sent < 60 && s.write_all(b"x").is_ok() {
            sent += 1;
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    std::thread::sleep(Duration::from_millis(500));
    // The pool is full: answered at once, not hung.
    let quick = std::time::Instant::now();
    assert_eq!(status_of(a, "/api/v1/session"), 503);
    assert!(quick.elapsed() < Duration::from_secs(3));
    // Within the read deadline every slow connection is let go.
    let deadline = started + node_ui::http::IO_TIMEOUT + Duration::from_secs(5);
    loop {
        if status_of(a, "/api/v1/session") == 200 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "slow clients still hold the UI after {:?}", started.elapsed());
        std::thread::sleep(Duration::from_millis(250));
    }
    for mut s in held {
        let mut buf = [0u8; 64];
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Closed by the server: end of stream or a reset, never a hang.
        assert!(
            !matches!(s.read(&mut buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut)
        );
    }
    trickler.join().unwrap();
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The pool is full, and a client's whole request arrives after the server
/// already answered 503: a client slow between its connect and its write,
/// as on a loaded machine. The answer stays readable. The server closed at
/// once before, the late request reset the connection, and Windows dropped
/// the unread answer: zero bytes, as the crowd test read 1 time in 90.
#[test]
fn a_request_that_arrives_after_the_busy_answer_still_reads_it() {
    let (h, _, dir) = serve("busy-late", Scenario::Window);
    let a = h.local_addr;
    let held: Vec<TcpStream> = (0..node_ui::MAX_ACTIVE).map(|_| TcpStream::connect(a).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    let request = format!("GET /api/v1/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", a.port());
    for wait in [50, 300] {
        let mut s = TcpStream::connect(a).unwrap();
        std::thread::sleep(Duration::from_millis(wait));
        s.write_all(request.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(wait));
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = Vec::new();
        let read = s.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out);
        assert!(read.is_ok(), "{wait} ms: {read:?} after {} bytes", out.len());
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{wait} ms: {text:?}");
        assert!(text.ends_with("busy; try again"), "{wait} ms: {text:?}");
    }
    drop(held);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn malformed_requests_get_an_answer_and_the_server_lives_on() {
    let (h, _, dir) = serve("malformed", Scenario::Window);
    let a = h.local_addr;
    assert_eq!(raw(a, "NOT HTTP AT ALL\r\n\r\n").status, 400);
    assert_eq!(
        raw(a, &format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX: {}\r\n\r\n", a.port(), "a".repeat(20_000))).status,
        431
    );
    let r = raw(
        a,
        &format!(
            "POST /api/v1/control HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            a.port()
        ),
    );
    assert_eq!(r.status, 400);
    // A client that connects and says nothing does not stop others.
    let _idle = TcpStream::connect(a).unwrap();
    assert_eq!(get(a, "/api/v1/session", "").status, 200);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// Settings › Peers: the list is read as the status is (an added peer's
/// address only to a logged-in caller), and changed as a control command
/// is (the bearer, or a session with its CSRF token and the page's Origin).
#[test]
fn the_peer_list_is_read_like_the_status_and_changed_like_a_command() {
    use node_ui::peers::{words, FakePeers, PeersReply, PeersView, FAKE_PEER_A};
    const ID: &str = "12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo";
    let (h, fake, dir) = serve("peers", Scenario::Window);
    let a = h.local_addr;
    assert_eq!(get(a, "/api/v1/peers", "").status, 404, "no keeper handed over yet");
    assert!(h.set_peers(Arc::new(FakePeers::default())));
    assert!(!h.set_peers(Arc::new(FakePeers::default())), "once");
    let list = |extra: &str| -> PeersView {
        let r = get(a, "/api/v1/peers", extra);
        assert_eq!(r.status, 200, "{}", r.text());
        serde_json::from_slice(&r.body).unwrap()
    };
    let built = list("").peers.len();
    assert_eq!(built, 4);

    let entry = format!("/ip4/198.51.100.7/tcp/6530/p2p/{ID}");
    let add = serde_json::json!({ "add": entry }).to_string();
    assert_eq!(post(a, "/api/v1/peers", &add, "").status, 401, "nobody");
    let (cookie, csrf) = login(&h);
    let c = format!("Cookie: {cookie}\r\n");
    let origin = format!("Origin: http://127.0.0.1:{}\r\n", a.port());
    let t = format!("X-CSRF-Token: {csrf}\r\n");
    assert_eq!(post(a, "/api/v1/peers", &add, &format!("{c}{origin}")).status, 403, "no CSRF token");
    assert_eq!(post(a, "/api/v1/peers", &add, &format!("{c}{t}Origin: http://evil.example\r\n")).status, 403);
    let ok = post(a, "/api/v1/peers", &add, &format!("{c}{t}{origin}"));
    assert_eq!(ok.status, 200, "{}", ok.text());
    let reply: PeersReply = serde_json::from_slice(&ok.body).unwrap();
    // Connected at once; nothing counts who runs it (D156).
    assert_eq!(reply.message, "Added. Connecting to it now.");
    assert!(!reply.restart);
    assert_eq!(reply.view.peers.len(), built + 1);
    assert!(fake.commands().is_empty(), "not a control command");

    // A friend's address is the operator's business; the built-in ones are
    // public.
    let anon = list("");
    assert!(anon.peers[0].address.starts_with("/onion3/"));
    assert!(anon.peers[built].address.is_empty() && anon.peers[built].peer_id == ID);
    assert_eq!(list(&c).peers[built].address, entry);

    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let refused = |body: String, status: u16, words: &str| {
        let r = post(a, "/api/v1/peers", &body, &bearer);
        assert_eq!(r.status, status, "{body}: {}", r.text());
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["error"], words, "{body}");
    };
    refused(serde_json::json!({ "add": "hello" }).to_string(), 400, words::NOT_AN_ADDRESS);
    refused(add.clone(), 400, words::ADDED);
    refused(serde_json::json!({ "remove": FAKE_PEER_A }).to_string(), 409, words::BUILT_IN_STAYS);
    refused(serde_json::json!({ "add": entry, "remove": entry }).to_string(), 400, words::ONE_CHANGE);
    refused(serde_json::json!({ "add": entry, "extra": 1 }).to_string(), 400, words::ONE_CHANGE);
    refused("not json".into(), 400, words::ONE_CHANGE);
    let r = raw(
        a,
        &format!(
            "POST /api/v1/peers HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{bearer}\r\n{add}",
            a.port(),
            add.len()
        ),
    );
    assert_eq!(r.status, 415);
    // The home Bootstrap switch: one change at a time, applied at the next start.
    refused(serde_json::json!({ "add": entry, "bootstrap": true }).to_string(), 400, words::ONE_CHANGE);
    let boot = |on: bool| {
        let r = post(a, "/api/v1/peers", &serde_json::json!({ "bootstrap": on }).to_string(), &bearer);
        assert_eq!(r.status, 200, "{}", r.text());
        serde_json::from_slice::<PeersReply>(&r.body).unwrap()
    };
    let on = boot(true);
    assert_eq!((on.message.as_str(), on.restart, on.view.bootstrap.on), (words::BOOTSTRAP_ON, true, true));
    assert!(!on.view.bootstrap.active, "applied at the next start");
    assert_eq!(boot(true).message, words::BOOTSTRAP_SAME);
    assert!(list("").bootstrap.on);
    assert_eq!(boot(false).message, words::BOOTSTRAP_OFF);
    let gone = post(a, "/api/v1/peers", &serde_json::json!({ "remove": ID }).to_string(), &bearer);
    assert_eq!(gone.status, 200, "{}", gone.text());
    assert_eq!(list("").peers.len(), built);
    drop(h);

    // The grant page keeps no list.
    let sign = start_sign_page("127.0.0.1:0".parse().unwrap(), fake).unwrap();
    sign.set_peers(Arc::new(FakePeers::default()));
    assert_eq!(get(sign.local_addr, "/api/v1/peers", "").status, 404);
    let _ = std::fs::remove_dir_all(dir);
}

/// The grant page has no status of its own: the session names the chain,
/// so its test strip names the test network (subjects round 3: "local" on
/// a devnet named otherwise).
#[test]
fn the_session_names_the_chain() {
    let dir = temp_dir("chain");
    let fake = Arc::new(FakeNode::new(Scenario::Final).on_test_network());
    let h =
        start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: DataDir::new(&dir) }, fake).unwrap();
    let s: serde_json::Value = serde_json::from_slice(&get(h.local_addr, "/api/v1/session", "").body).unwrap();
    assert_eq!(s["network"], "devnet");
    assert_eq!(s["chain_id"], "6529-validator-devnet-local");
}

/// Round 5: a signed-in page on a test network is told its data folder, so
/// the certificate page's `validator cert export` and `verify cert --full`
/// lines run as printed (judges round 5: a `DIR` placeholder). Never to a
/// page that can only look, and never on mainnet, whose validator finds its
/// own folder.
#[test]
fn the_session_names_the_data_folder_only_to_a_signed_in_test_network_page() {
    let (h, _, dir) = serve("datadir", Scenario::Devnet);
    let look: serde_json::Value = serde_json::from_slice(&get(h.local_addr, "/api/v1/session", "").body).unwrap();
    assert!(look["data_dir"].is_null(), "a page that can only look");
    let (cookie, _) = login(&h);
    let v: serde_json::Value =
        serde_json::from_slice(&get(h.local_addr, "/api/v1/session", &format!("Cookie: {cookie}\r\n")).body).unwrap();
    assert_eq!(v["data_dir"].as_str(), Some(dir.display().to_string().as_str()));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
    let (h, _, dir) = serve("datadir-main", Scenario::Final);
    let (cookie, _) = login(&h);
    let v: serde_json::Value =
        serde_json::from_slice(&get(h.local_addr, "/api/v1/session", &format!("Cookie: {cookie}\r\n")).body).unwrap();
    assert!(v["data_dir"].is_null(), "mainnet: never a path");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The app's window signs in with the token in a header, so the token is in
/// no URL. The header login works once, like the link, and is ignored when
/// it comes from another site; `?token=` still works for a browser.
#[test]
fn the_apps_header_login_works_once_and_never_cross_site() {
    let (h, _, dir) = serve("headerlogin", Scenario::Window);
    let a = h.local_addr;
    let token = |h: &UiHandle| h.login_url.split_once("token=").unwrap().1.to_string();
    let t = token(&h);
    let header = format!("{}: {t}\r\n", node_ui::routes::LOGIN_HEADER);
    let r = get(a, "/login", &format!("Sec-Fetch-Site: cross-site\r\n{header}"));
    assert_eq!(r.header("Location"), Some("/?login=elsewhere"));
    assert!(r.header("Set-Cookie").is_none());
    let r = get(a, "/login", &format!("Sec-Fetch-Site: none\r\n{header}"));
    assert_eq!(r.status, 303);
    assert_eq!(r.header("Location"), Some("/"));
    let pair = r.header("Set-Cookie").unwrap().split(';').next().unwrap().to_string();
    let s: serde_json::Value =
        serde_json::from_slice(&get(a, "/api/v1/session", &format!("Cookie: {pair}\r\n")).body).unwrap();
    assert_eq!(s["authenticated"], true);
    // Used up: the same token again is refused.
    assert_eq!(get(a, "/login", &header).header("Location"), Some("/?login=refused"));
    // A wrong header token is refused, and the query form still works.
    let r = get(a, "/login", &format!("{}: nope\r\n", node_ui::routes::LOGIN_HEADER));
    assert_eq!(r.header("Location"), Some("/?login=refused"));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
    let (h, _, dir) = serve("headerlogin2", Scenario::Window);
    let r = get(h.local_addr, &format!("/login?token={}", token(&h)), "");
    assert_eq!(r.header("Location"), Some("/"));
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// The session says whether the app's window opened it (its login header),
/// so the page can tell the window from a browser without guessing from the
/// user agent: a link never makes an app session, whatever it sends.
#[test]
fn the_session_says_whether_the_apps_window_opened_it() {
    let (h, _, dir) = serve("appflag", Scenario::Empty);
    let a = h.local_addr;
    let session = |pair: &str| -> serde_json::Value {
        serde_json::from_slice(&get(a, "/api/v1/session", &format!("Cookie: {pair}\r\n")).body).unwrap()
    };
    let cookie = |r: &Reply| r.header("Set-Cookie").unwrap().split(';').next().unwrap().to_string();
    let header =
        format!("{}: {}\r\n", node_ui::routes::LOGIN_HEADER, h.new_login_url().split_once("token=").unwrap().1);
    let app = get(a, "/login", &header);
    assert_eq!(session(&cookie(&app))["app"], true);
    let link = h.new_login_url();
    let browser = get(a, link.split_once(&a.port().to_string()).unwrap().1, "User-Agent: validator-app\r\n");
    assert_eq!(session(&cookie(&browser))["app"], false);
    // no session, no app
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&get(a, "/api/v1/session", "").body).unwrap()["app"], false);
    // rc.10: the app's own release, beside its login header, stays with its
    // session; a link's session never takes one, whatever it sends
    assert_eq!(session(&cookie(&app))["app_release"], serde_json::Value::Null);
    let with = format!(
        "{}: {}\r\n{}: 0.1.0-rc.10\r\n",
        node_ui::routes::LOGIN_HEADER,
        h.new_login_url().split_once("token=").unwrap().1,
        node_ui::routes::APP_RELEASE_HEADER
    );
    assert_eq!(session(&cookie(&get(a, "/login", &with)))["app_release"], "0.1.0-rc.10");
    // or as ?app= beside the header login (Windows: WebView2 sends one
    // extra request header only)
    let header_only = format!(
        "{}: {}
",
        node_ui::routes::LOGIN_HEADER,
        h.new_login_url().split_once("token=").unwrap().1
    );
    assert_eq!(session(&cookie(&get(a, "/login?app=0.1.0-rc.11", &header_only)))["app_release"], "0.1.0-rc.11");
    let link = h.new_login_url();
    let r = get(
        a,
        link.split_once(&a.port().to_string()).unwrap().1,
        &format!("{}: 0.1.0-rc.10\r\n", node_ui::routes::APP_RELEASE_HEADER),
    );
    assert_eq!(session(&cookie(&r))["app_release"], serde_json::Value::Null);
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// A link can open the page it was made for: the app's "Sign in your
/// browser" asks for one that opens the Authorize step. Only the page's own
/// paths: anything else is refused when the link is made, and leads home
/// when it is followed.
#[test]
fn a_login_link_can_open_the_step_it_was_made_for() {
    let (h, _, dir) = serve("loginnext", Scenario::Empty);
    let a = h.local_addr;
    let bearer = format!("Authorization: Bearer {}\r\n", h.admin_token());
    let mint = |body: &str| post(a, "/api/v1/session/login-url", body, &bearer);
    let r = mint(r#"{"next":"/setup/authorize"}"#);
    assert_eq!(r.status, 200);
    let url = serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["url"].as_str().unwrap().to_string();
    assert!(url.ends_with("&next=/setup/authorize"), "{url}");
    let path = url.split_once(&a.port().to_string()).unwrap().1;
    let r = get(a, path, "");
    assert_eq!(r.status, 303);
    assert_eq!(r.header("Location"), Some("/setup/authorize"));
    assert!(r.header("Set-Cookie").is_some());
    // used: refused, on the same page
    assert_eq!(get(a, path, "").header("Location"), Some("/setup/authorize?login=refused"));
    // a next that isn't one of the page's paths
    for bad in [
        r#"{"next":"https://evil.example/"}"#,
        r#"{"next":"//evil.example"}"#,
        r#"{"next":"/api/v1/status"}"#,
        r#"{"next":3}"#,
    ] {
        assert_eq!(mint(bad).status, 400, "{bad}");
    }
    assert_eq!(mint("not json").status, 400);
    // without one, as before (validator open sends {} or nothing)
    for body in ["{}", "", r#"{"next":null}"#] {
        let v: serde_json::Value = serde_json::from_slice(&mint(body).body).unwrap();
        assert!(!v["url"].as_str().unwrap().contains("next="), "{body}");
    }
    // a hand-made link with a foreign next leads home
    let t = h.new_login_url();
    let r = get(a, &format!("{}&next=https://evil.example/", t.split_once(&a.port().to_string()).unwrap().1), "");
    assert_eq!(r.header("Location"), Some("/"));
    // and the app's header login can name the page to open too
    let header =
        format!("{}: {}\r\n", node_ui::routes::LOGIN_HEADER, h.new_login_url().split_once("token=").unwrap().1);
    assert_eq!(get(a, "/login?next=/this", &header).header("Location"), Some("/this"));
    assert_eq!(node_ui::routes::after_login(node_ui::routes::Mode::SignPage, Some("/this")), "/grant");
    // the app's screens open How TDH is computed from ≡'s list too
    assert_eq!(node_ui::routes::after_login(node_ui::routes::Mode::Node, Some("/help/tdh")), "/help/tdh");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}
