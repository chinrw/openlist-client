//! Black-box link, get, open, Transfer, open_url, redirect, credential,
//! provider-cooldown, SSRF guard, and INV-16/18/19/20/24/29 tests.
mod common;

use std::{sync::{Arc, atomic::Ordering}, time::{Duration, Instant}};
use common::{LINK_UA, Reply, dir, file, local_sink, raw_tcp_server, start};
use futures_util::StreamExt;
use openlist_client::{Client, Error, Transfer};
use reqwest::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderValue, PROXY_AUTHORIZATION, RANGE, USER_AGENT};
use serde_json::json;
use tokio::sync::Notify;
use url::Url;

fn u(s: impl AsRef<str>) -> Url { s.as_ref().parse().unwrap() }

async fn read_all(mut t: Transfer) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    while let Some(ch) = t.chunk().await? { out.extend_from_slice(&ch); }
    Ok(out)
}

// I-04, I-10, I-11, I-12, I-15, I-19, I-20, I-21, I-24, BUG-08, BUG-17, BUG-21, BUG-27, BUG-29
#[tokio::test]
async fn link_get_caching_pacing_pending_cap_and_cancel() {
    let srv = start().await; srv.fake.accept_token("tok");
    srv.fake.put("/", vec![dir("w")]);
    srv.fake.put("/w", vec![file("a.mp3", 10), file("b.mp3", 10), file("c.mp3", 10)]);
    let c = srv.tok_client("tok");

    srv.fake.reply("link", "/w/a.mp3", Reply::Delay(Duration::from_millis(20), Box::new(Reply::Pass)));
    let res = futures_util::future::join_all([c.link("/w/a.mp3"), c.link("w//a.mp3"), c.link("/w/a.mp3/")]).await;
    let u0 = res[0].as_ref().unwrap().url.clone();
    assert!(res.iter().all(|r| r.as_ref().unwrap().url == u0) && srv.fake.hits("link", "/w/a.mp3") == 1);
    c.invalidate_link("/../bad"); c.invalidate_link("/w/a.mp3"); c.link("/w/a.mp3").await.unwrap();
    assert!(srv.fake.hits("link", "/w/a.mp3") == 2 && matches!(c.link("/w/nope").await, Err(Error::NotFound { .. })));

    // BUG-29 & I-10: provider Expiration (<=0, short, None, i64::MAX, i64::MIN) & bad wire links
    for exp in [Some(i64::MAX), Some(i64::MIN), Some(0), None, Some(25_000_000)] {
        srv.fake.set_link_expiration(exp); c.invalidate_link("/w/a.mp3");
        assert_eq!(c.link("/w/a.mp3").await.unwrap().expires_at.is_some(), exp.is_some());
    }
    tokio::time::sleep(Duration::from_millis(35)).await;
    let b0 = srv.fake.hits("link", "/w/a.mp3"); c.link("/w/a.mp3").await.unwrap();
    assert_eq!(srv.fake.hits("link", "/w/a.mp3"), b0 + 1);
    srv.fake.set_link_expiration(None);
    for bad in [
        json!({"url": ""}), json!({"url": "ftp://example.com/f"}),
        json!({"url": "http://example.com/f", "header": {"bad\nname": ["v"]}}),
        json!({"url": "http://example.com/f", "header": {"X-Ok": ["bad\nval"]}}),
    ] {
        srv.fake.reply("link", "/w/b.mp3", Reply::ok_data(bad));
        assert!(matches!(c.link("/w/b.mp3").await, Err(Error::Protocol { .. })));
    }

    // BUG-27: get("/") accepts empty name & rejects invalid non-empty name
    let ri = c.get("/").await.unwrap();
    assert!(ri.entry.is_dir && ri.entry.name.is_empty());
    srv.fake.reply("get", "/", Reply::ok_data(json!({"name": "../bad", "size": 0, "is_dir": true, "modified": "", "raw_url": ""})));
    assert!(matches!(c.get("/").await, Err(Error::InvalidPath { .. })));
    assert!(c.get("/w/a.mp3").await.unwrap().raw_url.ends_with("/files/w/a.mp3"));

    // BUG-17: bare 500 halves link_rate once per call; INFINITY stays INFINITY
    let mut cfg_th = srv.token_config("tok"); cfg_th.link_rate = 100.0;
    let cth = Client::new(cfg_th).unwrap();
    srv.fake.reply_n("link", "/w/a.mp3", 3, Reply::code(500, "bare"));
    assert!(cth.link("/w/a.mp3").await.is_err() && cth.limits().link_rate == 50.0);
    let mut cfg_inf = srv.token_config("tok"); cfg_inf.link_rate = f64::INFINITY;
    let cinf = Client::new(cfg_inf).unwrap();
    srv.fake.reply_n("get", "/w/a.mp3", 3, Reply::code(500, "770004"));
    assert!(cinf.get("/w/a.mp3").await.is_err() && cinf.limits().link_rate == f64::INFINITY);

    // BUG-08: max_pending_links cap, same-key coalescing, abort-on-drop frees slot
    let (a1, r1, a2, r2) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("link", "/w/a.mp3", Reply::gate(&a1, &r1, Reply::Pass));
    srv.fake.reply("link", "/w/b.mp3", Reply::gate(&a2, &r2, Reply::Pass));
    let mut pcfg = srv.token_config("tok"); pcfg.max_pending_links = 2;
    let pc = Client::new(pcfg).unwrap();
    let f1 = tokio::spawn({ let c = pc.clone(); async move { c.link("/w/a.mp3").await } });
    let f2 = tokio::spawn({ let c = pc.clone(); async move { c.link("/w/b.mp3").await } });
    a1.notified().await; a2.notified().await;
    assert!(matches!(pc.link("/w/c.mp3").await, Err(Error::Busy)));
    let f1j = tokio::spawn({ let c = pc.clone(); async move { c.link("/w/a.mp3").await } });
    f2.abort(); let _ = f2.await; tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(pc.link("/w/c.mp3").await.is_ok());
    r1.notify_one();
    assert!(f1.await.unwrap().is_ok() && f1j.await.unwrap().is_ok());

    // BUG-21: paced link waiter does NOT hold shared API slot (max_api_requests = 1)
    let mut scfg = srv.token_config("tok"); scfg.max_api_requests = 1; scfg.link_rate = 5.0; scfg.listing_ttl = Duration::ZERO;
    let sc = Client::new(scfg).unwrap();
    sc.link("/w/a.mp3").await.unwrap();
    let paced = tokio::spawn({ let c = sc.clone(); async move { c.link("/w/b.mp3").await } });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t0 = Instant::now(); sc.list("/w").await.unwrap();
    assert!(t0.elapsed() < Duration::from_millis(100));
    paced.abort(); let _ = paced.await;
}

// I-07, I-27, I-36, BUG-13, BUG-14, BUG-16, BUG-20
#[tokio::test]
async fn open_transfer_lifecycle_refresh_and_error_cleaning() {
    let srv = start().await; srv.fake.accept_token("tok");
    srv.fake.put("/w", vec![file("a.mp3", 20), file("b.mp3", 20)]);
    let mut cfg = srv.token_config("tok"); cfg.max_transfers = 1;
    let (c, eh) = (Client::new(cfg).unwrap(), HeaderMap::new());

    // Provider UA overrides caller UA; Range 206; Debug redacts query; stream holds permit until drop
    let mut hdrs = HeaderMap::new();
    hdrs.insert(USER_AGENT, HeaderValue::from_static("caller-ua"));
    hdrs.insert(RANGE, HeaderValue::from_static("bytes=9-"));
    let t = c.open("/w/a.mp3", &hdrs).await.unwrap();
    assert!(t.status() == 206 && t.headers().contains_key("content-range") && !format!("{t:?}").contains("serial="));
    let mut stream = t.into_stream();
    c.list("/w").await.unwrap();
    let wait_open = tokio::spawn({ let c = c.clone(); async move { c.open("/w/b.mp3", &HeaderMap::new()).await } });
    tokio::time::sleep(Duration::from_millis(25)).await; assert!(!wait_open.is_finished());
    let mut got = Vec::new();
    while let Some(ch) = stream.next().await { got.extend_from_slice(&ch.unwrap()); }
    assert_eq!(got, b"of /w/a.mp3");
    drop(stream);
    drop(tokio::time::timeout(Duration::from_millis(200), wait_open).await.unwrap().unwrap().unwrap());

    // BUG-20: refresh-once on 401/403/404; 2nd reject preserves body; blocked/not-found skips 2nd link; 500 unrefreshed
    for st in [401u16, 403, 404] {
        c.clear_caches(); srv.fake.reply("file", "/w/a.mp3", Reply::status(st, "expired"));
        assert_eq!(read_all(c.open("/w/a.mp3", &eh).await.unwrap()).await.unwrap(), b"contents of /w/a.mp3");
    }
    c.clear_caches(); let b0 = srv.fake.hits("link", "/w/a.mp3");
    srv.fake.reply("file", "/w/a.mp3", Reply::status(403, "first"));
    srv.fake.reply("file", "/w/a.mp3", Reply::status(403, "second-reason"));
    let err = c.open("/w/a.mp3", &eh).await.unwrap_err();
    assert!(matches!(&err, Error::Http { status: 403, body, .. } if body == "second-reason") && srv.fake.hits("link", "/w/a.mp3") == b0 + 2);
    for (st, body) in [(403u16, "<p>违规<i>内容</i></p>"), (404, "object <b>not found</b>")] {
        c.clear_caches(); let b0 = srv.fake.hits("link", "/w/a.mp3");
        srv.fake.reply("file", "/w/a.mp3", Reply::status(st, body));
        let err = c.open("/w/a.mp3", &eh).await.unwrap_err();
        assert!(matches!(err, Error::Http { status, .. } if status == st) && !err.is_retryable() && srv.fake.hits("link", "/w/a.mp3") == b0 + 1);
    }
    c.clear_caches(); let b0 = srv.fake.hits("link", "/w/a.mp3");
    srv.fake.reply("file", "/w/a.mp3", Reply::status(500, "err"));
    assert!(c.open("/w/a.mp3", &eh).await.unwrap().status() == 500 && srv.fake.hits("link", "/w/a.mp3") == b0 + 1);

    // BUG-13: truncated body -> retryable Transport on chunk() & into_stream(), URL query stripped
    let trunc = vec![(Duration::ZERO, b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\npartial".to_vec())];
    let (raw_url, _, handle) = raw_tcp_server(vec![trunc.clone(), trunc]).await;
    let url = u(format!("{raw_url}/f?sig=SECRET_Q"));
    let e1 = read_all(c.open_url(&url, &eh).await.unwrap()).await.unwrap_err();
    assert!(matches!(&e1, Error::Transport { retryable: true, message, .. } if !message.contains("SECRET_Q")));
    let mut s = c.open_url(&url, &eh).await.unwrap().into_stream();
    let mut e2 = None; while let Some(it) = s.next().await { if let Err(e) = it { e2 = Some(e); break; } }
    drop(s);
    assert!(matches!(e2, Some(Error::Transport { retryable: true, .. })));
    handle.abort();

    // BUG-16: clean_body universal properties via Transfer::error_for_status()
    let mut late = vec![b'x'; 4000]; late.extend_from_slice(b"\n<p>\xe8\xbf\x9d\xe8\xa7\x84<i>\xe5\x86\x85\xe5\xae\xb9</i></p>");
    let cases: [(&[u8], Option<&str>); 4] = [
        (b"  a\x00\x1b\n\t  b  ", None),
        (b"\xff\xfe bad utf8 HTTPS://cdn.example/f?sig=SECRET1 Http://x/770004", Some("770004")),
        (b"a<b: <!-- unclosed object <b>not\nfound</b>", Some("object not found")),
        (&late, Some("违规内容")),
    ];
    for (i, (raw_body, marker)) in cases.into_iter().enumerate() {
        srv.fake.reply("raw", &format!("/cb{i}"), Reply::status(500, raw_body.to_vec()));
        let err = c.open_url(&u(format!("{}/raw/cb{i}", srv.fake.other_host())), &eh).await.unwrap().error_for_status().await.unwrap_err();
        let Error::Http { body, .. } = &err else { panic!("{err:?}") };
        assert!(!body.chars().any(char::is_control) && !body.contains("  ") && body == body.trim() && !body.contains("SECRET1"));
        assert!(!body.to_ascii_lowercase().contains("http://") && !body.to_ascii_lowercase().contains("https://"));
        if let Some(m) = marker { assert!(body.contains(m), "missing {m:?} in {body:?}"); }
    }
}

// I-23, I-31, BUG-03, BUG-10, BUG-12, BUG-14, BUG-15, BUG-23, BUG-24
#[tokio::test]
async fn provider_cooldown_isolation_and_open_url_redirects() {
    let srv = start().await; srv.fake.accept_token("tok"); srv.fake.put("/w", vec![file("a.mp3", 10)]);
    let mut cfg = srv.token_config("tok"); cfg.cooldown_budget = Duration::from_millis(50); cfg.link_rate = 100.0;
    let (c, eh) = (Client::new(cfg).unwrap(), HeaderMap::new());

    // BUG-03/15/23/24: provider 429 isolates transfer cooldown & returns RateLimited before 300s cap
    srv.fake.reply("raw", "/p429", Reply::status_hdr(429, "Retry-After", "999999", "slow"));
    let ext = u(format!("{}/raw/p429", srv.fake.other_host()));
    assert!(matches!(c.open_url(&ext, &eh).await, Err(Error::RateLimited)) && c.limits().cooldown == Duration::ZERO);
    c.list("/w").await.unwrap(); c.link("/w/a.mp3").await.unwrap();
    assert!(matches!(c.open_url(&ext, &eh).await, Err(Error::RateLimited)));

    // BUG-10: slow provider releases API slot after OpenList redirect (max_api_requests = 1)
    let mut cfg2 = srv.token_config("tok"); cfg2.max_api_requests = 1; cfg2.link_rate = 100.0; cfg2.listing_ttl = Duration::ZERO;
    let c2 = Client::new(cfg2).unwrap();
    let (arr, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("raw", "/w/a.mp3", Reply::gate(&arr, &rel, Reply::Pass));
    let d_url = u(format!("{}/d/w/a.mp3", srv.url));
    let dl = tokio::spawn({ let c = c2.clone(); let du = d_url.clone(); async move { c.open_url(&du, &HeaderMap::new()).await } });
    arr.notified().await; c2.list("/w").await.unwrap(); rel.notify_one();
    assert_eq!(read_all(dl.await.unwrap().unwrap()).await.unwrap(), b"contents of /w/a.mp3");

    // BUG-12 & I-31: redirect statuses, non-http, and exact 10 vs 11 redirect cap
    assert!(matches!(c2.open_url(&u("ftp://example.com/a"), &eh).await, Err(Error::InvalidPath { .. })));
    for st in [301u16, 302, 303, 307, 308] {
        srv.fake.reply("any", "/r_ok", Reply::redirect(st, "/raw/w/a.mp3"));
        assert_eq!(c2.open_url(&u(format!("{}/r_ok", srv.fake.other_host())), &eh).await.unwrap().status(), 200);
    }
    for (st, loc) in [(300u16, Some("/raw/w/a.mp3")), (304, Some("/raw/w/a.mp3")), (302, None), (302, Some("ftp://x/a"))] {
        srv.fake.reply("any", "/r_stop", loc.map_or_else(|| Reply::status(st, ""), |l| Reply::redirect(st, l)));
        let t = c2.open_url(&u(format!("{}/r_stop", srv.fake.other_host())), &eh).await.unwrap();
        assert!(t.status() == st && matches!(t.error_for_status().await, Err(Error::Http { status, .. }) if status == st));
    }
    for (hops, ok) in [(10usize, true), (11, false)] {
        for i in 0..hops { srv.fake.reply("any", &format!("/h{i}"), Reply::redirect(302, format!("/h{}", i + 1))); }
        let res = c2.open_url(&u(format!("{}/h0", srv.fake.other_host())), &eh).await;
        assert_eq!(res.is_ok(), ok);
        if !ok { assert!(matches!(res, Err(Error::Protocol { .. }))); }
    }
    for i in 0..11 { srv.fake.reply("any", &format!("/oh{i}"), Reply::redirect(302, format!("/oh{}", i + 1))); }
    srv.fake.reply("link", "/w/a.mp3", Reply::ok_data(json!({"url": format!("{}/oh0", srv.fake.other_host())})));
    assert!(c2.open("/w/a.mp3", &eh).await.is_err());

    // BUG-14: OpenList /d permanent/not-found errors preserve link_rate; bare 500 halves it
    for (st, body) in [(404u16, ""), (500, "object not found"), (403, "违规内容")] {
        srv.fake.reply("d", "/w/a.mp3", Reply::status(st, body));
        assert!(c2.open_url(&d_url, &eh).await.is_err() && c2.limits().link_rate == 100.0);
    }
    srv.fake.reply("d", "/w/a.mp3", Reply::status(500, "upstream"));
    assert!(c2.open_url(&d_url, &eh).await.is_err() && c2.limits().link_rate == 50.0);
}

// I-28, I-29, I-30, BUG-09, BUG-10, BUG-12, BUG-30
#[tokio::test]
async fn credential_monotonicity_prefix_and_ssrf_guard() {
    let srv = start().await; srv.fake.accept_token("ol-tok"); srv.fake.put("/w", vec![file("a.mp3", 10)]);
    let mut pcfg = srv.token_config("ol-tok"); pcfg.url = u(format!("{}/openlist", srv.url));
    let (pc, eh) = (Client::new(pcfg).unwrap(), HeaderMap::new());

    srv.fake.reply("any", "/openlist/h0", Reply::redirect(302, format!("{}/openlist/h1", srv.url)));
    srv.fake.reply("any", "/openlist/h1", Reply::redirect(302, format!("{}/ext", srv.fake.other_host())));
    srv.fake.reply("any", "/ext", Reply::redirect(307, format!("{}/openlist/h2", srv.url)));
    let mut hdrs = HeaderMap::new();
    hdrs.insert(AUTHORIZATION, HeaderValue::from_static("caller-auth"));
    hdrs.insert(COOKIE, HeaderValue::from_static("sid=1"));
    hdrs.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic p"));
    srv.fake.clear_reqs();
    assert_eq!(pc.open_url(&u(format!("{}/openlist/h0", srv.url)), &hdrs).await.unwrap().status(), 200);
    let trace: Vec<_> = srv.fake.reqs().into_iter().map(|r| (
        r.path, r.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_owned),
        r.headers.contains_key(COOKIE), r.headers.contains_key(PROXY_AUTHORIZATION),
    )).collect();
    assert_eq!(trace, [
        ("/openlist/h0".into(), Some("ol-tok".into()), true, true), ("/openlist/h1".into(), Some("ol-tok".into()), true, true),
        ("/ext".into(), None, false, false), ("/openlist/h2".into(), None, false, false),
    ]);

    srv.fake.clear_reqs(); srv.fake.reply("any", "/openlist/leave", Reply::redirect(302, "/openlist-other/x"));
    pc.open_url(&u(format!("{}/openlist/leave", srv.url)), &eh).await.unwrap();
    let last = srv.fake.reqs().pop().unwrap();
    assert!(last.path == "/openlist-other/x" && !last.headers.contains_key(AUTHORIZATION));
    srv.fake.clear_reqs();
    Client::new(srv.guest_config()).unwrap().open_url(&u(format!("{}/d/w/a.mp3", srv.url)), &eh).await.unwrap();
    assert!(srv.fake.reqs().iter().all(|r| !r.headers.contains_key(AUTHORIZATION)));

    // BUG-09 & BUG-30: SSRF guard blocks local IPs, other ports, localhost, and redirects with 0 hits
    let (sink_url, sink_hits) = local_sink().await;
    let mut gcfg = srv.token_config("ol-tok"); gcfg.local_links = false; gcfg.request_timeout = Duration::from_millis(150);
    let gc = Client::new(gcfg).unwrap();
    assert_eq!(gc.open("/w/a.mp3", &eh).await.unwrap().status(), 200);
    let mut lh_cfg = srv.token_config("ol-tok"); lh_cfg.url = u(format!("http://localhost:{}", srv.port)); lh_cfg.local_links = false;
    assert_eq!(Client::new(lh_cfg).unwrap().open_url(&u(format!("http://LOCALHOST.:{}/raw/w/a.mp3", srv.port)), &eh).await.unwrap().status(), 200);

    for target in [
        sink_url.clone(), "http://169.254.169.254/latest".into(), "http://0.0.0.0/x".into(), "http://[::1]/x".into(),
        "http://[fe80::1]/x".into(), "http://[::ffff:127.0.0.1]/x".into(), "http://[64:ff9b::127.0.0.1]/x".into(),
        srv.fake.other_host(), format!("http://sub.localhost:{}", srv.port),
    ] { assert!(gc.open_url(&u(&target), &eh).await.is_err(), "allowed {target}"); }
    srv.fake.reply("any", "/ssrf_r", Reply::redirect(302, &sink_url));
    assert!(matches!(gc.open_url(&u(format!("{}/ssrf_r", srv.url)), &eh).await, Err(Error::Protocol { .. })));
    srv.fake.reply("link", "/w/a.mp3", Reply::ok_data(json!({"url": format!("{}/ssrf_r", srv.url)})));
    srv.fake.reply("any", "/ssrf_r", Reply::redirect(302, &sink_url));
    gc.clear_caches();
    assert!(gc.open("/w/a.mp3", &eh).await.is_err() && sink_hits.load(Ordering::SeqCst) == 0);
}

// INV-16: concurrent open() refresh with rotating headers on same URL must not evict fresh link
#[tokio::test]
async fn inv16_open_refresh_preserves_rotated_header_link() {
    let srv = start().await; srv.fake.accept_token("tok");
    let same = format!("{}/files/w/rot.mp3", srv.url);
    for v in ["v1", "v2", "v3"] {
        srv.fake.reply("link", "/w/rot.mp3", Reply::ok_data(json!({"url": same, "header": {"User-Agent": [LINK_UA], "X-Rot": [v]}})));
    }
    let (a2, r2, a1, r1) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("file", "/w/rot.mp3", Reply::status(403, "old"));
    srv.fake.reply("file", "/w/rot.mp3", Reply::gate(&a2, &r2, Reply::status(403, "old")));
    srv.fake.reply("file", "/w/rot.mp3", Reply::gate(&a1, &r1, Reply::Pass));
    let c = srv.tok_client("tok"); c.link("/w/rot.mp3").await.unwrap();
    let t1 = tokio::spawn({ let c = c.clone(); async move { c.open("/w/rot.mp3", &HeaderMap::new()).await } });
    let t2 = tokio::spawn({ let c = c.clone(); async move { c.open("/w/rot.mp3", &HeaderMap::new()).await } });
    a2.notified().await; a1.notified().await; r1.notify_one(); r2.notify_one();
    assert!(t1.await.unwrap().unwrap().status() == 200 && t2.await.unwrap().unwrap().status() == 200 && srv.fake.hits("link", "/w/rot.mp3") == 2);
}

// INV-18: trailing-dot OpenList host matches is_openlist (auth + throttle + API cooldown)
#[tokio::test]
async fn inv18_trailing_dot_openlist_host_is_recognized() {
    let srv = start().await; srv.fake.accept_token("dot-tok"); srv.fake.put("/w", vec![file("a.mp3", 10)]);
    let mut cfg = srv.token_config("dot-tok");
    cfg.url = u(format!("http://localhost:{}", srv.port)); cfg.local_links = false; cfg.link_rate = 100.0; cfg.cooldown_budget = Duration::from_millis(50);
    let (c, eh, dot) = (Client::new(cfg).unwrap(), HeaderMap::new(), u(format!("http://localhost.:{}/d/w/a.mp3", srv.port)));

    srv.fake.clear_reqs(); srv.fake.reply("d", "/w/a.mp3", Reply::status(200, "direct"));
    assert_eq!(c.open_url(&dot, &eh).await.unwrap().status(), 200);
    let req = srv.fake.reqs().into_iter().find(|r| r.path == "/d/w/a.mp3").unwrap();
    assert_eq!(req.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()), Some("dot-tok"));
    srv.fake.reply("d", "/w/a.mp3", Reply::status(500, "upstream"));
    assert!(matches!(c.open_url(&dot, &eh).await, Err(Error::Http { status: 500, .. })) && c.limits().link_rate == 50.0);
    srv.fake.reply("d", "/w/a.mp3", Reply::status_hdr(429, "Retry-After", "300", "slow"));
    assert!(matches!(c.open_url(&dot, &eh).await, Err(Error::RateLimited)) && c.limits().cooldown > Duration::ZERO);
}

// INV-19: percent-encoded traversal under prefixed OpenList URL never receives Authorization
#[tokio::test]
async fn inv19_prefixed_openlist_blocks_encoded_traversal_token_leak() {
    let srv = start().await; srv.fake.accept_token("prefix-secret");
    let mut cfg = srv.token_config("prefix-secret"); cfg.url = u(format!("{}/openlist", srv.url));
    let (c, eh) = (Client::new(cfg).unwrap(), HeaderMap::new());
    for path in ["/openlist/%2e%2e/other/leak", "/openlist/%2E%2E/other/leak", "/openlist/%2e%2e%2fother/leak", "/openlist/..%2fother/leak", "/openlist/a%2f..%2f..%2fb", "/openlist/a%5c..%5c..%5cb"] {
        srv.fake.clear_reqs();
        let _ = c.open_url(&u(format!("{}{path}", srv.url)), &eh).await;
        assert!(srv.fake.reqs().iter().all(|r| !r.headers.contains_key(AUTHORIZATION)), "leaked auth to {path}");
    }
}

// INV-20: SSRF guard blocks RFC8215 NAT64, SIIT, 6to4, IPv6 local multicast, file://, and cross-scheme
#[tokio::test]
async fn inv20_ssrf_guard_blocks_ipv6_transition_and_cross_scheme() {
    let srv = start().await; srv.fake.accept_token("tok");
    let mut cfg = srv.token_config("tok"); cfg.local_links = false; cfg.request_timeout = Duration::from_millis(80);
    let (c, eh) = (Client::new(cfg).unwrap(), HeaderMap::new());
    for target in [
        "http://[64:ff9b:1::127.0.0.1]/f".into(), "http://[64:ff9b:1::169.254.169.254]/f".into(),
        "http://[::ffff:0:127.0.0.1]/f".into(), "http://[2002:7f00:0001::1]/f".into(),
        "http://[ff01::1]/f".into(), "http://[ff02::1]/f".into(), format!("https://127.0.0.1:{}/f", srv.port),
    ] {
        let err = c.open_url(&u(&target), &eh).await.unwrap_err();
        assert!(matches!(err, Error::Protocol { .. }), "target={target} got {err:?}");
    }
    assert!(matches!(c.open_url(&u("file:///etc/passwd"), &eh).await, Err(Error::InvalidPath { .. })));
    srv.fake.reply("link", "/w/f", Reply::ok_data(json!({"url": "file:///etc/passwd"})));
    assert!(matches!(c.open("/w/f", &eh).await, Err(Error::Protocol { .. })));
}

// INV-24 (part 2): clean_body via HTTP error redacts URL query even when URL contains spaces
#[tokio::test]
async fn inv24_clean_body_redacts_url_with_space() {
    let srv = start().await; srv.fake.accept_token("tok");
    srv.fake.reply("raw", "/space", Reply::status(500, "err https://cdn.example/my file?sig=CANARY_SPACE_99"));
    let err = srv.tok_client("tok").open_url(&u(format!("{}/raw/space", srv.fake.other_host())), &HeaderMap::new()).await.unwrap().error_for_status().await.unwrap_err();
    let Error::Http { body, .. } = err else { panic!("{err:?}") };
    assert!(!body.contains("CANARY_SPACE_99"), "leaked query in spaced URL: {body:?}");
}

// INV-29: open_url checks guard before cooldown/slot, and !openlist redirect hops honor transfer_cooldown
#[tokio::test]
async fn inv29_open_url_guard_before_cooldown_and_hop_transfer_cooldown() {
    let srv = start().await; srv.fake.accept_token("tok"); srv.fake.put("/w", vec![file("hop.mp3", 10)]);
    let eh = HeaderMap::new();
    let mut gcfg = srv.token_config("tok"); gcfg.local_links = false; gcfg.cooldown_budget = Duration::from_millis(50);
    let gc = Client::new(gcfg).unwrap();
    srv.fake.reply("list", "/cool", Reply::status_hdr(429, "Retry-After", "3600", "wait"));
    assert!(matches!(gc.list("/cool").await, Err(Error::RateLimited)));
    let err = gc.open_url(&u("http://169.254.169.254/latest"), &eh).await.unwrap_err();
    assert!(matches!(err, Error::Protocol { .. }), "guard must run before cooldown: {err:?}");

    let mut hcfg = srv.token_config("tok"); hcfg.cooldown_budget = Duration::from_millis(50);
    let hc = Client::new(hcfg).unwrap();
    let (arr, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("d", "/w/hop.mp3", Reply::gate(&arr, &rel, Reply::redirect(302, format!("{}/raw/w/hop.mp3", srv.fake.other_host()))));
    srv.fake.reply("raw", "/trig", Reply::status_hdr(429, "Retry-After", "300", "slow"));
    let hop = tokio::spawn({ let c = hc.clone(); let du = u(format!("{}/d/w/hop.mp3", srv.url)); async move { c.open_url(&du, &HeaderMap::new()).await } });
    arr.notified().await;
    assert!(matches!(hc.open_url(&u(format!("{}/raw/trig", srv.fake.other_host())), &eh).await, Err(Error::RateLimited)));
    rel.notify_one();
    assert!(matches!(hop.await.unwrap(), Err(Error::RateLimited)) && srv.fake.hits("raw", "/w/hop.mp3") == 0);
}
