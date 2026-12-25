//! Black-box link, get, open, Transfer, open_url, redirects, credentials,
//! SSRF guard, and INV-16/18/19/20/24/29/37 tests.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use common::{Reply, Server, UA, ent, gate, ms, raw_tcp, start, tag, u};
use futures_util::StreamExt;
use openlist_client::{Auth, Client, Error, Transfer};
use reqwest::header::{AUTHORIZATION, COOKIE, HeaderMap, PROXY_AUTHORIZATION, RANGE, USER_AGENT};
use serde_json::json;

type TR = Result<Transfer, Error>;
fn ck<T>(r: &Result<T, Error>, exp: &str) {
    assert_eq!(tag(r), exp);
}
fn r1(s: &Server, e: &str, p: &str, r: Reply) {
    s.rep(e, p, 1, r);
}
fn sp_o(c: &Client, p: &'static str) -> tokio::task::JoinHandle<TR> {
    let x = c.clone();
    tokio::spawn(async move { x.open(p, &HeaderMap::new()).await })
}
fn sp_u(c: &Client, url: url::Url) -> tokio::task::JoinHandle<TR> {
    let x = c.clone();
    tokio::spawn(async move { x.open_url(&url, &HeaderMap::new()).await })
}
async fn read_all(mut t: Transfer) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    while let Some(ch) = t.chunk().await? {
        out.extend_from_slice(&ch);
    }
    Ok(out)
}
async fn sink() -> (String, Arc<AtomicUsize>) {
    let h = Arc::new(AtomicUsize::new(0));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (c, url) = (h.clone(), format!("http://{}", l.local_addr().unwrap()));
    let app = axum::Router::new().fallback(move || {
        c.fetch_add(1, Ordering::SeqCst);
        async { "s" }
    });
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, h)
}

#[tokio::test]
async fn link_get_open_and_cleaning() {
    let (srv, eh) = (start().await, HeaderMap::new());
    srv.put("/", vec![ent("w", true, 0)]);
    srv.put(
        "/w",
        vec![
            ent("a", false, 20),
            ent("b", false, 20),
            ent("c", false, 20),
        ],
    );
    let c = srv.tok(|_| {});
    let (a, r) = gate();
    r1(&srv, "link", "/w/a", Reply::gate(&a, &r, None));
    let x = c.clone();
    let j = tokio::spawn(async move {
        futures_util::future::join_all([x.link("/w/a"), x.link("w//a"), x.link("/w/a/")]).await
    });
    a.notified().await;
    r.notify_one();
    let rs = j.await.unwrap();
    let u0 = rs[0].as_ref().unwrap().url.clone();
    assert!(rs.iter().all(|x| x.as_ref().unwrap().url == u0) && srv.hits("link", "/w/a") == 1);
    c.invalidate_link("/../bad");
    c.invalidate_link("/w/a");
    c.link("/w/a").await.unwrap();
    assert_eq!(srv.hits("link", "/w/a"), 2);
    ck(&c.link("/w/no").await, "NotFound");

    for exp in [
        Some(i64::MAX),
        Some(i64::MIN),
        Some(0),
        None,
        Some(25_000_000),
    ] {
        let lu = format!("{}/files/w/a", srv.url);
        r1(
            &srv,
            "link",
            "/w/a",
            Reply::env(
                200,
                "ok",
                json!({"url": lu, "header": {"User-Agent": [UA]}, "Expiration": exp}),
            ),
        );
        c.invalidate_link("/w/a");
        assert_eq!(
            c.link("/w/a").await.unwrap().expires_at.is_some(),
            exp.is_some()
        );
    }
    tokio::time::sleep(ms(35)).await;
    let b0 = srv.hits("link", "/w/a");
    c.link("/w/a").await.unwrap();
    assert_eq!(srv.hits("link", "/w/a"), b0 + 1);
    for bad in [
        json!({"url":""}),
        json!({"url":"ftp://x/f"}),
        json!({"url":"http://x/f","header":{"bad\nn":["v"]}}),
        json!({"url":"http://x/f","header":{"X":["bad\nv"]}}),
    ] {
        r1(&srv, "link", "/w/b", Reply::env(200, "ok", bad));
        ck(&c.link("/w/b").await, "Protocol");
    }

    assert!(c.get("/").await.unwrap().entry.name.is_empty());
    for bad in [".", "../bad"] {
        r1(
            &srv,
            "get",
            "/",
            Reply::env(
                200,
                "ok",
                json!({"name": bad, "size": 0, "is_dir": true, "raw_url": ""}),
            ),
        );
        ck(&c.get("/").await, "InvalidPath");
    }
    r1(
        &srv,
        "get",
        "/w/a",
        Reply::env(
            200,
            "ok",
            json!({"name": "../bad", "size": 0, "is_dir": false, "raw_url": ""}),
        ),
    );
    ck(&c.get("/w/a").await, "InvalidPath");
    assert!(c.get("/w/a").await.unwrap().raw_url.ends_with("/files/w/a"));

    let cth = srv.tok(|g| g.link_rate = 100.0);
    srv.rep("link", "/w/a", 3, Reply::env(500, "bare", json!(null)));
    assert!(cth.link("/w/a").await.is_err() && cth.limits().link_rate == 50.0);
    let cinf = srv.tok(|g| g.link_rate = f64::INFINITY);
    srv.rep("get", "/w/a", 3, Reply::env(500, "770004", json!(null)));
    assert!(cinf.get("/w/a").await.is_err() && cinf.limits().link_rate == f64::INFINITY);

    let ((a1, r1g), (a2, r2g)) = (gate(), gate());
    r1(&srv, "link", "/w/a", Reply::gate(&a1, &r1g, None));
    r1(&srv, "link", "/w/b", Reply::gate(&a2, &r2g, None));
    let pc = srv.tok(|g| g.max_pending_links = 2);
    let f1 = tokio::spawn({
        let x = pc.clone();
        async move { x.link("/w/a").await }
    });
    let f2 = tokio::spawn({
        let x = pc.clone();
        async move { x.link("/w/b").await }
    });
    a1.notified().await;
    a2.notified().await;
    ck(&pc.link("/w/c").await, "Busy");
    let fj = tokio::spawn({
        let x = pc.clone();
        async move { x.link("/w/a").await }
    });
    f2.abort();
    let _ = f2.await;
    tokio::time::sleep(ms(15)).await;
    assert!(pc.link("/w/c").await.is_ok());
    r1g.notify_one();
    assert!(f1.await.unwrap().is_ok() && fj.await.unwrap().is_ok());

    let sc = srv.tok(|g| {
        (g.max_api_requests, g.link_rate, g.listing_ttl) = (1, 5.0, ms(0));
    });
    sc.link("/w/a").await.unwrap();
    let p = tokio::spawn({
        let x = sc.clone();
        async move { x.link("/w/b").await }
    });
    tokio::time::sleep(ms(20)).await;
    let t0 = Instant::now();
    sc.list("/w").await.unwrap();
    assert!(t0.elapsed() < ms(100));
    p.abort();
    let _ = p.await;

    let oc = srv.tok(|g| {
        (g.max_transfers, g.cooldown_budget) = (1, ms(50));
    });
    let mut hs = HeaderMap::new();
    hs.insert(USER_AGENT, "caller".parse().unwrap());
    hs.insert(RANGE, "bytes=9-".parse().unwrap());
    let t = oc.open("/w/a", &hs).await.unwrap();
    assert!(t.status() == 206 && t.headers().contains_key("content-range"));
    assert!(!format!("{t:?}").contains("serial="));
    let mut s = t.into_stream();
    oc.list("/w").await.unwrap();
    let wo = sp_o(&oc, "/w/b");
    tokio::time::sleep(ms(25)).await;
    assert!(!wo.is_finished());
    let mut got = Vec::new();
    while let Some(ch) = s.next().await {
        got.extend_from_slice(&ch.unwrap());
    }
    drop(s);
    assert_eq!(got, b"of /w/a");
    drop(
        tokio::time::timeout(ms(200), wo)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
    );

    for st in [401u16, 403, 404] {
        oc.clear_caches();
        r1(&srv, "file", "/w/a", Reply::st(st, "exp"));
        assert_eq!(
            read_all(oc.open("/w/a", &eh).await.unwrap()).await.unwrap(),
            b"contents of /w/a"
        );
    }
    oc.clear_caches();
    let b0 = srv.hits("link", "/w/a");
    r1(&srv, "file", "/w/a", Reply::st(403, "first"));
    r1(&srv, "file", "/w/a", Reply::st(403, "second"));
    let e = oc.open("/w/a", &eh).await.unwrap_err();
    assert!(matches!(&e, Error::Http { status: 403, body, .. } if body == "second"));
    assert_eq!(srv.hits("link", "/w/a"), b0 + 2);
    for (st, raw, exp) in [
        (403, "<p>违规<i>内容</i></p>", "违规内容"),
        (404, "object <b>not found</b>", "object not found"),
    ] {
        oc.clear_caches();
        let b0 = srv.hits("link", "/w/a");
        r1(&srv, "file", "/w/a", Reply::st(st, raw));
        let e = oc.open("/w/a", &eh).await.unwrap_err();
        assert!(
            matches!(&e, Error::Http { status, body, .. } if *status == st && body.contains(exp))
        );
        assert!(!e.is_retryable() && srv.hits("link", "/w/a") == b0 + 1);
    }
    oc.clear_caches();
    let b0 = srv.hits("link", "/w/a");
    r1(&srv, "file", "/w/a", Reply::st(500, "err"));
    assert!(
        oc.open("/w/a", &eh).await.unwrap().status() == 500 && srv.hits("link", "/w/a") == b0 + 1
    );
    for st in [429u16, 503] {
        let rc = srv.tok(|g| g.cooldown_budget = ms(50));
        r1(&srv, "file", "/w/a", Reply::ra(st, "301"));
        ck(&rc.open("/w/a", &eh).await, "RateLimited");
    }

    let tr = vec![(
        ms(0),
        b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npartial".to_vec(),
    )];
    let (ru, _) = raw_tcp(vec![tr.clone(), tr]).await;
    let url = u(format!("{ru}/f?sig=SEC_Q"));
    let e1 = read_all(oc.open_url(&url, &eh).await.unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(&e1, Error::Transport { retryable: true, message, .. } if !message.contains("SEC_Q"))
    );
    let mut s = oc.open_url(&url, &eh).await.unwrap().into_stream();
    let mut e2 = None;
    while let Some(it) = s.next().await {
        if let Err(e) = it {
            e2 = Some(e);
            break;
        }
    }
    drop(s);
    assert!(matches!(
        e2,
        Some(Error::Transport {
            retryable: true,
            ..
        })
    ));

    let mut late = vec![b'x'; 4000];
    late.extend_from_slice(b"\n<p>\xe8\xbf\x9d\xe8\xa7\x84<i>\xe5\x86\x85\xe5\xae\xb9</i></p>");
    let cs: [(&[u8], &[&str]); 5] = [
        (b"  a\x00\x1b\n\t  b  ", &[]),
        (
            b"\xff\xfe HTTPS://cdn.ex/f?sig=SEC1 Http://x/770004",
            &["770004"],
        ),
        (b"a<b: <!-- object <b>not\nfound</b>", &["object not found"]),
        (&late, &["违规内容"]),
        (
            br#"{"url": "https://cdn.example/f?sig=SEC1", "error": "forbidden"}"#,
            &["error", "forbidden"],
        ),
    ];
    for (i, (raw, need)) in cs.into_iter().enumerate() {
        r1(
            &srv,
            "raw",
            &format!("/cb{i}"),
            Reply::st(500, raw.to_vec()),
        );
        let t = oc
            .open_url(&u(format!("{}/raw/cb{i}", srv.other())), &eh)
            .await
            .unwrap();
        let Error::Http { body, .. } = t.error_for_status().await.unwrap_err() else {
            panic!()
        };
        let lo = body.to_ascii_lowercase();
        assert!(
            !body.chars().any(char::is_control) && !body.contains("  ") && !body.contains("SEC1")
        );
        assert!(!lo.contains("http://") && !lo.contains("https://"));
        assert!(need.iter().all(|m| body.contains(m)), "{body:?}");
    }
}

#[tokio::test]
async fn redirects_credentials_ssrf_and_inv() {
    let (srv, eh) = (start().await, HeaderMap::new());
    let ou = |p: &str| u(format!("{}{p}", srv.url));
    let ex = |p: &str| u(format!("{}{p}", srv.other()));
    srv.put("/w", vec![ent("a", false, 10), ent("hop", false, 10)]);
    let c = srv.tok(|g| {
        (g.cooldown_budget, g.link_rate) = (ms(50), 100.0);
    });
    r1(&srv, "raw", "/p", Reply::ra(429, "999999"));
    ck(&c.open_url(&ex("/raw/p"), &eh).await, "RateLimited");
    assert_eq!(c.limits().cooldown, ms(0));
    let _ = (c.list("/w").await.unwrap(), c.link("/w/a").await.unwrap());
    ck(&c.open_url(&ex("/raw/p"), &eh).await, "RateLimited");

    let c2 = srv.tok(|g| {
        (g.max_api_requests, g.link_rate, g.listing_ttl) = (1, 100.0, ms(0));
    });
    let (a, r) = gate();
    r1(&srv, "raw", "/w/a", Reply::gate(&a, &r, None));
    let dl = sp_u(&c2, ou("/d/w/a"));
    a.notified().await;
    c2.list("/w").await.unwrap();
    r.notify_one();
    assert_eq!(
        read_all(dl.await.unwrap().unwrap()).await.unwrap(),
        b"contents of /w/a"
    );

    ck(&c2.open_url(&u("ftp://ex/a"), &eh).await, "InvalidPath");
    for st in [301, 302, 303, 307, 308] {
        r1(&srv, "any", "/ro", Reply::loc(st, "/raw/w/a"));
        assert_eq!(c2.open_url(&ex("/ro"), &eh).await.unwrap().status(), 200);
    }
    for (st, l) in [
        (300, Some("/raw/w/a")),
        (304, Some("/raw/w/a")),
        (302, None),
        (302, Some("ftp://x/a")),
    ] {
        r1(
            &srv,
            "any",
            "/rs",
            l.map_or_else(|| Reply::st(st, ""), |x| Reply::loc(st, x)),
        );
        let t = c2.open_url(&ex("/rs"), &eh).await.unwrap();
        assert!(
            t.status() == st
                && matches!(t.error_for_status().await, Err(Error::Http { status, .. }) if status == st)
        );
    }
    for (hops, ok) in [(10usize, true), (11, false)] {
        for i in 0..hops {
            r1(
                &srv,
                "any",
                &format!("/h{i}"),
                Reply::loc(302, format!("/h{}", i + 1)),
            );
        }
        assert_eq!(c2.open_url(&ex("/h0"), &eh).await.is_ok(), ok);
    }
    for i in 0..11 {
        r1(
            &srv,
            "any",
            &format!("/o{i}"),
            Reply::loc(302, format!("/o{}", i + 1)),
        );
    }
    r1(
        &srv,
        "link",
        "/w/a",
        Reply::env(200, "ok", json!({"url": format!("{}/o0", srv.other())})),
    );
    assert!(c2.open("/w/a", &eh).await.is_err());
    for (st, b) in [(404, ""), (500, "object not found"), (403, "违规内容")] {
        r1(&srv, "d", "/w/a", Reply::st(st, b));
        assert!(c2.open_url(&ou("/d/w/a"), &eh).await.is_err() && c2.limits().link_rate == 100.0);
    }
    r1(&srv, "d", "/w/a", Reply::st(500, "up"));
    assert!(c2.open_url(&ou("/d/w/a"), &eh).await.is_err() && c2.limits().link_rate == 50.0);

    let pc = srv.tok(|g| g.url = ou("/openlist"));
    r1(
        &srv,
        "any",
        "/openlist/h0",
        Reply::loc(302, format!("{}/openlist/h1", srv.url)),
    );
    r1(
        &srv,
        "any",
        "/openlist/h1",
        Reply::loc(302, format!("{}/ext", srv.other())),
    );
    r1(
        &srv,
        "any",
        "/ext",
        Reply::loc(307, format!("{}/openlist/h2", srv.url)),
    );
    let mut hs = HeaderMap::new();
    hs.insert(AUTHORIZATION, "caller".parse().unwrap());
    hs.insert(COOKIE, "s=1".parse().unwrap());
    hs.insert(PROXY_AUTHORIZATION, "Basic p".parse().unwrap());
    srv.st().reqs.clear();
    assert_eq!(
        pc.open_url(&ou("/openlist/h0"), &hs)
            .await
            .unwrap()
            .status(),
        200
    );
    let tr: Vec<_> = srv
        .st()
        .reqs
        .iter()
        .map(|(p, h, _)| {
            (
                p.clone(),
                h.contains_key(AUTHORIZATION),
                h.contains_key(COOKIE),
            )
        })
        .collect();
    assert_eq!(
        tr,
        [
            ("/openlist/h0".into(), true, true),
            ("/openlist/h1".into(), true, true),
            ("/ext".into(), false, false),
            ("/openlist/h2".into(), false, false),
        ]
    );
    srv.st().reqs.clear();
    r1(
        &srv,
        "any",
        "/openlist/lv",
        Reply::loc(302, "/openlist-other/x"),
    );
    pc.open_url(&ou("/openlist/lv"), &eh).await.unwrap();
    assert!(!srv.st().reqs.last().unwrap().1.contains_key(AUTHORIZATION));
    srv.st().reqs.clear();
    srv.cli(Auth::Anonymous, |_| {})
        .open_url(&ou("/d/w/a"), &eh)
        .await
        .unwrap();
    assert!(
        srv.st()
            .reqs
            .iter()
            .all(|(_, h, _)| !h.contains_key(AUTHORIZATION))
    );

    let (su, sh) = sink().await;
    let gc = srv.tok(|g| {
        (g.local_links, g.request_timeout) = (false, ms(150));
    });
    assert_eq!(gc.open("/w/a", &eh).await.unwrap().status(), 200);
    let lc = srv.tok(|g| {
        g.url = u(format!("http://localhost:{}", srv.port));
        g.local_links = false;
    });
    assert_eq!(
        lc.open_url(&u(format!("http://LOCALHOST.:{}/raw/w/a", srv.port)), &eh)
            .await
            .unwrap()
            .status(),
        200
    );
    let bad_u = [
        su.as_str(),
        "http://169.254.169.254/",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[64:ff9b::127.0.0.1]/",
        &srv.other(),
        &format!("http://sub.localhost:{}", srv.port),
    ];
    for t in bad_u {
        assert!(gc.open_url(&u(t), &eh).await.is_err(), "{t}");
    }
    r1(&srv, "any", "/sr", Reply::loc(302, &su));
    ck(&gc.open_url(&ou("/sr"), &eh).await, "Protocol");
    r1(
        &srv,
        "link",
        "/w/a",
        Reply::env(200, "ok", json!({"url": format!("{}/sr", srv.url)})),
    );
    r1(&srv, "any", "/sr", Reply::loc(302, &su));
    gc.clear_caches();
    assert!(gc.open("/w/a", &eh).await.is_err() && sh.load(Ordering::SeqCst) == 0);

    // INV-16, INV-18, INV-19, INV-20, INV-24 (spaced URL), INV-29
    let same = format!("{}/files/w/rot", srv.url);
    for v in ["v1", "v2", "v3"] {
        r1(
            &srv,
            "link",
            "/w/rot",
            Reply::env(
                200,
                "ok",
                json!({"url": same, "header": {"User-Agent": [UA], "X-R": [v]}}),
            ),
        );
    }
    let ((a2, r2), (a1, r1g)) = (gate(), gate());
    r1(&srv, "file", "/w/rot", Reply::st(403, "old"));
    r1(
        &srv,
        "file",
        "/w/rot",
        Reply::gate(&a2, &r2, Some(Reply::st(403, "old"))),
    );
    r1(&srv, "file", "/w/rot", Reply::gate(&a1, &r1g, None));
    let tc = srv.tok(|_| {});
    tc.link("/w/rot").await.unwrap();
    let (t1, t2) = (sp_o(&tc, "/w/rot"), sp_o(&tc, "/w/rot"));
    a2.notified().await;
    a1.notified().await;
    r1g.notify_one();
    r2.notify_one();
    assert!(
        t1.await.unwrap().unwrap().status() == 200 && t2.await.unwrap().unwrap().status() == 200
    );
    assert_eq!(srv.hits("link", "/w/rot"), 2);

    let dc = srv.tok(|g| {
        g.url = u(format!("http://localhost:{}", srv.port));
        (g.local_links, g.link_rate, g.cooldown_budget) = (false, 100.0, ms(50));
    });
    let dot = u(format!("http://localhost.:{}/d/w/a", srv.port));
    srv.st().reqs.clear();
    r1(&srv, "d", "/w/a", Reply::st(200, "ok"));
    assert_eq!(dc.open_url(&dot, &eh).await.unwrap().status(), 200);
    assert_eq!(
        srv.st()
            .reqs
            .iter()
            .find(|(p, _, _)| p == "/d/w/a")
            .unwrap()
            .1[AUTHORIZATION],
        "tok"
    );
    r1(&srv, "d", "/w/a", Reply::st(500, "up"));
    assert!(dc.open_url(&dot, &eh).await.is_err() && dc.limits().link_rate == 50.0);
    r1(&srv, "d", "/w/a", Reply::ra(429, "300"));
    ck(&dc.open_url(&dot, &eh).await, "RateLimited");
    assert!(dc.limits().cooldown > ms(0));

    for p in [
        "%2e%2e/o",
        "%2E%2E/o",
        "%2e%2e%2fo",
        "..%2fo",
        "a%2f..%2f..%2fb",
        "a%5c..%5c..%5cb",
    ] {
        srv.st().reqs.clear();
        let _ = pc.open_url(&ou(&format!("/openlist/{p}")), &eh).await;
        assert!(
            srv.st()
                .reqs
                .iter()
                .all(|(_, h, _)| !h.contains_key(AUTHORIZATION)),
            "{p}"
        );
    }
    let bad6 = [
        "http://[64:ff9b:1::127.0.0.1]/f",
        "http://[::ffff:0:127.0.0.1]/f",
        "http://[2002:7f00:1::1]/f",
        "http://[ff01::1]/f",
        "http://[ff02::1]/f",
        &format!("https://127.0.0.1:{}/f", srv.port),
    ];
    for t in bad6 {
        ck(&gc.open_url(&u(t), &eh).await, "Protocol");
    }
    ck(
        &gc.open_url(&u("file:///etc/passwd"), &eh).await,
        "InvalidPath",
    );
    r1(
        &srv,
        "link",
        "/w/f",
        Reply::env(200, "ok", json!({"url": "file:///etc/passwd"})),
    );
    ck(&gc.open("/w/f", &eh).await, "Protocol");

    r1(
        &srv,
        "raw",
        "/sp",
        Reply::st(500, "err https://cdn.ex/my file?sig=CANARY_SP"),
    );
    let t = tc.open_url(&ex("/raw/sp"), &eh).await.unwrap();
    assert!(
        matches!(t.error_for_status().await, Err(Error::Http { body, .. }) if !body.contains("CANARY_SP"))
    );
    let g2 = srv.tok(|g| {
        (g.local_links, g.cooldown_budget) = (false, ms(50));
    });
    r1(&srv, "list", "/cool", Reply::ra(429, "3600"));
    ck(&g2.list("/cool").await, "RateLimited");
    ck(
        &g2.open_url(&u("http://169.254.169.254/"), &eh).await,
        "Protocol",
    );
    let hc = srv.tok(|g| g.cooldown_budget = ms(50));
    let (ah, rh) = gate();
    r1(
        &srv,
        "d",
        "/w/hop",
        Reply::gate(
            &ah,
            &rh,
            Some(Reply::loc(302, format!("{}/raw/w/hop", srv.other()))),
        ),
    );
    r1(&srv, "raw", "/tr", Reply::ra(429, "300"));
    let hop = sp_u(&hc, ou("/d/w/hop"));
    ah.notified().await;
    ck(&hc.open_url(&ex("/raw/tr"), &eh).await, "RateLimited");
    rh.notify_one();
    ck(&hop.await.unwrap(), "RateLimited");
    assert_eq!(srv.hits("raw", "/w/hop"), 0);
}
