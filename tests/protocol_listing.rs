//! Black-box protocol, auth, pagination, cooldown, listing cache, stat,
//! randomized walk oracle, and INV-09/11/22/26/28/30/31 counterexample tests.
mod common;

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use common::{FakeFile, Reply, Rng, dir, file, raw_tcp_server, start};
use openlist_client::{Auth, Client, Config, Entry, Error, ErrorKind, Listing};
use serde_json::{Value, json};
use tokio::sync::Notify;

// I-32, I-38, BUG-01
#[tokio::test]
async fn auth_matrix_relogin_singleflight_and_lockout() {
    let srv = start().await;
    srv.fake.put("/w", vec![file("a.mp3", 1)]);
    srv.fake.reply("login", "/", Reply::Delay(Duration::from_millis(25), Box::new(Reply::Pass)));
    let c = srv.client();
    futures_util::future::join_all((0..6).map(|_| { let c = c.clone(); async move { c.list("/w").await.unwrap() } })).await;
    assert_eq!(srv.fake.logins(), 1);

    // Concurrent 401 stampede triggers 1 re-login; persistent 401 stops after 1 re-login
    srv.fake.expire_tokens();
    srv.fake.reply("login", "/", Reply::Delay(Duration::from_millis(25), Box::new(Reply::Pass)));
    c.clear_caches();
    let futs: Vec<_> = (0..5).map(|i| { let p = format!("/d{i}"); srv.fake.put(&p, vec![]); let c = c.clone(); async move { c.list(&p).await.unwrap() } }).collect();
    futures_util::future::join_all(futs).await;
    assert_eq!(srv.fake.logins(), 2);
    srv.fake.reply_n("list", "/p401", 2, Reply::code(401, "expired"));
    assert!(matches!(c.list("/p401").await, Err(Error::Api { code: 401, .. })) && srv.fake.logins() == 3);

    // Transient login 500 retries 3x; wrong password -> Error::Login
    srv.fake.reply_n("login", "/", 2, Reply::status(500, "flaky"));
    assert!(srv.client().list("/w").await.is_ok() && srv.fake.logins() == 4);
    let mut bad_pw = srv.config();
    bad_pw.auth = Auth::Password { username: common::USER.into(), password: "wrong".into() };
    assert!(matches!(Client::new(bad_pw).unwrap().list("/w").await, Err(Error::Login { .. })));

    // Token & Anonymous: 0 logins, 401 -> Error::Login
    srv.fake.accept_token("fixed-tok");
    assert!(srv.tok_client("fixed-tok").list("/w").await.is_ok());
    assert!(matches!(srv.tok_client("bad").list("/w").await, Err(Error::Login { code: 401, .. })));
    assert!(matches!(Client::new(srv.guest_config()).unwrap().list("/w").await, Err(Error::Login { code: 401, .. })));
    srv.fake.enable_guest();
    assert!(Client::new(srv.guest_config()).unwrap().list("/w").await.is_ok() && srv.fake.logins() == 4);

    // Reverse-proxy base path prefix routes all 5 API calls under /openlist/api/...
    srv.fake.clear_reqs();
    let mut pcfg = srv.token_config("fixed-tok"); pcfg.url = format!("{}/openlist", srv.url).parse().unwrap();
    let pc = Client::new(pcfg).unwrap();
    pc.list("/w").await.unwrap(); pc.get("/w/a.mp3").await.unwrap(); pc.link("/w/a.mp3").await.unwrap();
    pc.put_bytes("/w/b.bin", bytes::Bytes::from_static(b"x")).await.unwrap(); pc.remove("/w", &["a.mp3".into()]).await.unwrap();
    assert!(srv.fake.reqs().len() == 5 && srv.fake.reqs().iter().all(|r| r.path.starts_with("/openlist/api/")));

    // BUG-01: login lockout envelope 429 triggers >=60s cooldown; short-budget callers fail without re-login
    srv.fake.reply("login", "/", Reply::code(429, "too many login attempts"));
    let mut lcfg = srv.config(); lcfg.cooldown_budget = Duration::from_millis(50);
    let lc = Client::new(lcfg).unwrap();
    let b0 = srv.fake.hits("login", "/");
    assert!(matches!(lc.list("/w").await, Err(Error::RateLimited)) && lc.limits().cooldown >= Duration::from_secs(50));
    assert!(matches!(lc.list("/w").await, Err(Error::RateLimited)) && srv.fake.hits("login", "/") == b0 + 1);
}

// I-10, I-33, I-34, BUG-04, BUG-05, BUG-06
#[tokio::test]
async fn pagination_wire_safety_and_response_size_caps() {
    let srv = start().await;
    srv.fake.accept_token("tok");
    srv.fake.put("/p", (0..5).map(|i| file(&format!("f{i}"), i)).collect());
    let mut cfg = srv.token_config("tok"); cfg.per_page = 2;
    let c = Client::new(cfg).unwrap();

    // Multi-page list + refresh=true on page 1 ONLY, never retried
    assert_eq!(c.list("/p").await.unwrap().entries.len(), 5);
    srv.fake.clear_reqs();
    c.refresh("/p").await.unwrap();
    let flags: Vec<(u64, bool)> = srv.fake.reqs().into_iter().filter(|r| r.path == "/api/fs/list").map(|r| {
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        (v["page"].as_u64().unwrap(), v["refresh"].as_bool().unwrap())
    }).collect();
    assert_eq!(flags, [(1, true), (2, false), (3, false)]);
    srv.fake.reply("list", "/p", Reply::status(502, "gw"));
    assert!(matches!(c.refresh("/p").await, Err(Error::Http { status: 502, .. })) && srv.fake.hits("list", "/p") == 7);

    // BUG-04: mid-pagination vanish / grow / empty / null+total>0 -> Incomplete (never NotFound)
    c.clear_caches();
    srv.fake.reply("list", "/p", Reply::Pass); srv.fake.reply("list", "/p", Reply::hook(|f| f.remove_dir("/p"), Reply::Pass));
    let err = c.list("/p").await.unwrap_err();
    assert!(matches!(err, Error::Incomplete { got: 2, total: 5, .. }) && err.kind() == ErrorKind::Unavailable);
    srv.fake.put("/p", (0..5).map(|i| file(&format!("f{i}"), i)).collect());
    srv.fake.reply("list", "/p", Reply::Pass); srv.fake.reply("list", "/p", Reply::hook(|f| f.push_entry("/p", file("late", 1)), Reply::Pass));
    assert!(matches!(c.list("/p").await, Err(Error::Incomplete { .. })));
    srv.fake.put("/p", (0..5).map(|i| file(&format!("f{i}"), i)).collect());
    srv.fake.reply("list", "/p", Reply::Pass); srv.fake.reply("list", "/p", Reply::ok_data(json!({"content": [], "total": 5})));
    assert!(matches!(c.list("/p").await, Err(Error::Incomplete { .. })));
    srv.fake.reply("list", "/null0", Reply::ok_data(json!({"content": null, "total": 0})));
    assert!(c.list("/null0").await.unwrap().entries.is_empty());
    srv.fake.reply("list", "/null2", Reply::ok_data(json!({"content": null, "total": 2})));
    assert!(matches!(c.list("/null2").await, Err(Error::Incomplete { got: 0, total: 2, .. })));

    // BUG-05: invalid wire names / negative size / bad time poison nothing; hash_info & zero time parsed
    for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        srv.fake.reply("list", "/bad", Reply::ok_data(json!({"content": [{"name": bad, "size": 1, "is_dir": false, "modified": ""}], "total": 1})));
        assert!(matches!(c.list("/bad").await, Err(Error::InvalidPath { .. })));
    }
    srv.fake.put("/bad", vec![file("good", 1)]);
    assert_eq!(c.list("/bad").await.unwrap().entries[0].name, "good");
    for (p, obj) in [("/neg", json!({"name": "a", "size": -1, "is_dir": false, "modified": ""})), ("/badt", json!({"name": "a", "size": 1, "is_dir": false, "modified": "bad"}))] {
        srv.fake.reply("list", p, Reply::ok_data(json!({"content": [obj], "total": 1})));
        assert!(matches!(c.list(p).await, Err(Error::Protocol { .. })));
    }
    srv.fake.reply("list", "/meta", Reply::ok_data(json!({"content": [{"name": "h", "size": 7, "is_dir": false, "modified": "0001-01-01T00:00:00Z", "hash_info": {"md5": "abc"}}], "total": 1})));
    let meta = c.list("/meta").await.unwrap();
    assert_eq!((meta.entries[0].modified, meta.entries[0].hashes.get("md5").map(String::as_str)), (None, Some("abc")));

    // API redirects never followed; 403 upstream 1 hit; 502 retries 3x; bad JSON leaks no raw secret
    srv.fake.reply("list", "/r302", Reply::redirect(302, format!("{}/files/secret", srv.url)));
    assert!(matches!(c.list("/r302").await, Err(Error::Http { status: 302, .. })) && srv.fake.hits("list", "/r302") == 1);
    srv.fake.reply("list", "/u403", Reply::code(403, "denied"));
    assert!(c.list("/u403").await.unwrap_err().kind() == ErrorKind::Upstream && srv.fake.hits("list", "/u403") == 1);
    srv.fake.reply_n("list", "/t502", 2, Reply::status(502, "gw")); srv.fake.put("/t502", vec![]);
    assert!(c.list("/t502").await.is_ok() && srv.fake.hits("list", "/t502") == 3);
    srv.fake.reply("list", "/badj", Reply::status(200, "RAW_SECRET_JSON{"));
    let ej = c.list("/badj").await.unwrap_err();
    assert!(matches!(ej, Error::Protocol { .. }) && !format!("{ej} {ej:?}").contains("RAW_SECRET_JSON"));

    // BUG-06: exact max_response_bytes L vs L-1 on Content-Length and 3-chunk streams
    let ok_json = br#"{"code":200,"message":"ok","data":{"content":[],"total":0}}"#;
    let exact = ok_json.len();
    let chunked = |cs: &[&[u8]]| -> Vec<(Duration, Vec<u8>)> {
        let mut out = vec![(Duration::ZERO, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec())];
        for ch in cs { out.extend([(Duration::ZERO, format!("{:x}\r\n", ch.len()).into_bytes()), (Duration::ZERO, ch.to_vec()), (Duration::ZERO, b"\r\n".to_vec())]); }
        out.push((Duration::ZERO, b"0\r\n\r\n".to_vec())); out
    };
    let fixed = |b: &[u8]| vec![(Duration::ZERO, [format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len()).as_bytes(), b].concat())];
    let ch3 = [&ok_json[..15], &ok_json[15..35], &ok_json[35..]];
    let (raw_url, _, handle) = raw_tcp_server(vec![fixed(ok_json), fixed(ok_json), chunked(&ch3), chunked(&ch3)]).await;
    for (limit, ok) in [(exact, true), (exact - 1, false), (exact, true), (exact - 1, false)] {
        let mut rcfg = Config::with_token(raw_url.parse().unwrap(), "tok"); rcfg.max_response_bytes = limit;
        let res = Client::new(rcfg).unwrap().list("/x").await;
        assert_eq!(res.is_ok(), ok, "limit={limit} res={res:?}");
        if !ok { assert!(matches!(res, Err(Error::Protocol { .. }))); }
    }
    handle.abort();
}

// I-20, I-21, I-22, I-24, I-33, BUG-02, BUG-15, BUG-22
#[tokio::test]
async fn cooldown_budget_throttle_recovery_and_cancel() {
    let srv = start().await;
    srv.fake.accept_token("tok");
    for d in ["/a", "/b", "/d"] { srv.fake.put(d, vec![]); }

    // 429 without Retry-After uses retry_delay within budget and succeeds
    let mut cfg = srv.token_config("tok");
    cfg.retry_delay = Duration::from_millis(15); cfg.cooldown_budget = Duration::from_millis(200);
    cfg.listing_ttl = Duration::ZERO; cfg.list_concurrency = 2;
    let c = Client::new(cfg).unwrap();
    srv.fake.reply("list", "/a", Reply::status(429, "slow"));
    assert!(c.list("/a").await.is_ok());

    // BUG-02: mid-sleep cooldown extension past budget wakes waiter immediately
    let (arr, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("list", "/d", Reply::gate(&arr, &rel, Reply::status_hdr(429, "Retry-After", "300", "long")));
    let mut cfg2 = srv.token_config("tok"); cfg2.retry_delay = Duration::from_millis(200); cfg2.cooldown_budget = Duration::from_millis(300);
    let c2 = Client::new(cfg2).unwrap();
    let inflight = tokio::spawn({ let c = c2.clone(); async move { c.refresh("/d").await } });
    arr.notified().await;
    srv.fake.reply("list", "/a", Reply::status(429, "short"));
    assert!(matches!(c2.refresh("/a").await, Err(Error::Http { status: 429, .. })));
    let waiter = tokio::spawn({ let c = c2.clone(); async move { c.list("/b").await } });
    tokio::time::sleep(Duration::from_millis(15)).await;
    let t0 = Instant::now(); rel.notify_one();
    assert!(matches!(waiter.await.unwrap(), Err(Error::RateLimited)) && t0.elapsed() < Duration::from_millis(120));
    assert!(matches!(inflight.await.unwrap(), Err(Error::RateLimited)));

    // BUG-15: over-budget pause on final attempt of list and login -> RateLimited
    srv.fake.reply_n("list", "/a", 3, Reply::status_hdr(503, "Retry-After", "301", "busy"));
    assert!(matches!(c.list("/a").await, Err(Error::RateLimited)));
    let mut lcfg = srv.config(); lcfg.cooldown_budget = Duration::from_millis(50);
    srv.fake.reply_n("login", "/", 3, Reply::status_hdr(429, "Retry-After", "301", "busy"));
    assert!(matches!(Client::new(lcfg).unwrap().list("/a").await, Err(Error::RateLimited)));

    // BUG-22 & I-21: bare 500 keeps window; 770004 halves once; 20 successes recover; cancel frees window
    srv.fake.put("/th", vec![]);
    let mut cfg3 = srv.token_config("tok"); cfg3.list_concurrency = 2; cfg3.listing_ttl = Duration::ZERO;
    let c3 = Client::new(cfg3).unwrap();
    srv.fake.reply_n("list", "/th", 3, Reply::code(500, "bare"));
    assert!(c3.list("/th").await.is_err() && c3.limits().list_window == 2);
    srv.fake.reply_n("list", "/th", 3, Reply::code(500, "770004 访问频繁"));
    assert!(c3.list("/th").await.is_err() && c3.limits().list_window == 1 && c3.limits().link_rate == 1000.0);
    for _ in 0..20 { c3.list("/th").await.unwrap(); }
    assert_eq!(c3.limits().list_window, 2);

    let (a2, r2) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("list", "/th", Reply::gate(&a2, &r2, Reply::Pass));
    let mut cfg4 = srv.token_config("tok"); cfg4.list_concurrency = 1;
    let c4 = Client::new(cfg4).unwrap();
    let h = tokio::spawn({ let c = c4.clone(); async move { c.list("/th").await } });
    a2.notified().await; h.abort(); let _ = h.await;
    assert!(c4.list("/b").await.is_ok());
}

// I-04, I-11, I-12, I-13, I-18, BUG-25, BUG-33
#[tokio::test]
async fn listing_cache_stat_equivalence_and_recheck() {
    let srv = start().await;
    srv.fake.accept_token("tok");
    srv.fake.put("/w", vec![file("a", 1)]); srv.fake.put("/x", vec![file("b", 2)]);
    let mut cfg = srv.token_config("tok");
    cfg.listing_cache_capacity = 1; cfg.stat_recheck_age = Duration::from_millis(30);
    let c = Client::new(cfg).unwrap();

    for p in ["/w", "/w/", "w//"] { c.list(p).await.unwrap(); }
    c.invalidate_listing("/../bad");
    assert_eq!(srv.fake.hits("list", "/w"), 1);
    c.list("/x").await.unwrap(); c.list("/w").await.unwrap(); // BUG-25: capacity == 1 eviction
    assert_eq!(srv.fake.hits("list", "/w"), 2);

    // In-flight clear_caches prevents stale populate
    let (arr, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("list", "/w", Reply::gate(&arr, &rel, Reply::Pass));
    c.invalidate_listing("/w");
    let inflight = tokio::spawn({ let c = c.clone(); async move { c.list("/w").await.unwrap() } });
    arr.notified().await; c.clear_caches(); rel.notify_one(); inflight.await.unwrap();
    c.list("/w").await.unwrap();
    assert_eq!(srv.fake.hits("list", "/w"), 4);

    // stat("/") offline; fresh miss 0 hits; stale concurrent miss burst relists once
    assert!(c.stat("/").await.unwrap().is_dir && srv.fake.hits("list", "/") == 0);
    assert!(matches!(c.stat("/w/missing").await, Err(Error::NotFound { .. })) && srv.fake.hits("list", "/w") == 4);
    tokio::time::sleep(Duration::from_millis(35)).await;
    srv.fake.push_entry("/w", file("late", 9));
    let res = futures_util::future::join_all((0..6).map(|_| c.stat("/w/late"))).await;
    assert!(res.into_iter().all(|r| r.unwrap().size == 9) && srv.fake.hits("list", "/w") == 5);

    // BUG-33: stat first-match equivalence across sizes < 64, == 64, > 64 with duplicates
    let mut rng = Rng::new();
    let c2 = srv.tok_client("tok");
    for sz in [0usize, 1, 63, 64, 65, 130] {
        let dp = format!("/sz{sz}");
        srv.fake.put(&dp, (0..sz).map(|i| { let mut f = file(&format!("n{}", rng.usize((sz / 2).max(1))), i as u64); f.sign = format!("s{i}"); f }).collect());
        let listed = c2.list(&dp).await.unwrap();
        for _ in 0..4 {
            for probe in [0, sz / 3, sz / 2, sz + 5] {
                let name = format!("n{probe}");
                assert_eq!(c2.stat(&format!("{dp}/{name}")).await.ok().as_ref(), listed.find(&name), "seed={} sz={sz}", rng.seed());
            }
        }
    }
}

// I-35, BUG-18
#[tokio::test]
async fn randomized_walk_and_walk_partial_oracle() {
    let srv = start().await;
    let mut rng = Rng::new();
    let seed = rng.seed();

    for case in 0..5 {
        srv.fake.reset(); srv.fake.accept_token("tok");
        let (mut tree, mut fails, mut build) = (HashMap::<String, Vec<FakeFile>>::new(), HashSet::new(), vec![("/root".to_owned(), 0usize)]);
        while let Some((d, depth)) = build.pop() {
            let mut es: Vec<FakeFile> = Vec::new();
            for i in 0..rng.usize(5) {
                let name = if i > 0 && rng.usize(4) == 0 { es[0].name.clone() } else { format!("e{i}") };
                if depth < 2 && rng.bool() {
                    es.push(dir(&name));
                    let ch = format!("{d}/{name}");
                    if !tree.contains_key(&ch) {
                        if rng.usize(5) == 0 { fails.insert(ch); } else { tree.insert(ch.clone(), vec![]); build.push((ch, depth + 1)); }
                    }
                } else { es.push(file(&name, (i + 1) as u64)); }
            }
            tree.insert(d, es);
        }
        for (k, v) in &tree { srv.fake.put(k, v.clone()); }
        for fd in &fails { srv.fake.reply_n("list", fd, 4, Reply::code(403, "no perm")); }

        let (mut exp_e, mut exp_a, mut exp_f, mut exp_l, mut q) = (vec![], vec![], vec![], vec![], VecDeque::from(["/root".to_owned()]));
        while let Some(d) = q.pop_front() {
            if fails.contains(&d) { exp_f.push(d); continue; }
            exp_l.push(d.clone());
            let mut cnts: BTreeMap<&str, usize> = BTreeMap::new();
            for e in &tree[&d] { *cnts.entry(&e.name).or_default() += 1; }
            for (n, k) in &cnts { if *k > 1 { exp_a.push(format!("{d}/{n}")); } }
            for e in &tree[&d] {
                if cnts[e.name.as_str()] == 1 {
                    let p = format!("{d}/{}", e.name);
                    if e.is_dir { q.push_back(p.clone()); }
                    exp_e.push(p);
                }
            }
        }
        exp_e.sort(); exp_a.sort(); exp_f.sort(); exp_l.sort();

        let mut cfg = srv.token_config("tok"); cfg.list_concurrency = 2;
        let c = Client::new(cfg).unwrap();
        let mut seen = Vec::new();
        let pw = c.walk_partial("/root", |l| seen.push(l.path.clone())).await.unwrap();
        seen.sort();
        assert_eq!(pw.entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>(), exp_e, "seed={seed} case={case}");
        assert_eq!(pw.failed.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), exp_f, "seed={seed} case={case}");
        assert_eq!((&pw.ambiguous, &seen, pw.is_complete()), (&exp_a, &exp_l, exp_f.is_empty() && exp_a.is_empty()));
        assert!(srv.fake.list_peak.load(Ordering::SeqCst) <= 2);
        assert_eq!(srv.fake.reqs().iter().filter(|r| r.path.contains("/link") || r.path.contains("/get")).count(), 0);
        if !fails.is_empty() { assert!(c.walk("/root").await.is_err()); } else {
            let full = c.walk("/root").await.unwrap();
            assert!(full.windows(2).all(|w| w[0].path <= w[1].path));
        }
    }

    // Failed root, RateLimited/Login abort, and BUG-18 large duplicate listing
    let c = srv.tok_client("tok");
    let miss = c.walk_partial("/missing", |_| {}).await.unwrap();
    assert!(miss.failed.len() == 1 && !miss.is_complete());
    srv.fake.reply("list", "/stop", Reply::status_hdr(429, "Retry-After", "300", "slow"));
    let mut scfg = srv.token_config("tok"); scfg.cooldown_budget = Duration::from_millis(50);
    assert!(matches!(Client::new(scfg).unwrap().walk_partial("/stop", |_| {}).await, Err(Error::RateLimited)));
    assert!(matches!(srv.tok_client("bad").walk_partial("/stop", |_| {}).await, Err(Error::Login { .. })));

    let pairs = 2_000usize;
    let es: Vec<Entry> = (0..pairs).flat_map(|i| {
        let e = Entry { name: format!("d{i}"), is_dir: false, size: 1, modified: None, sign: String::new(), hashes: BTreeMap::new() };
        [e.clone(), e]
    }).collect();
    let mut calls = 0;
    let pw = c.walk_partial_from(Arc::new(Listing { path: "/big".into(), entries: es, provider: "F".into(), fetched_at: Instant::now() }), |_| calls += 1).await.unwrap();
    assert!(calls == 1 && pw.entries.is_empty() && pw.ambiguous.len() == pairs && !pw.is_complete());
}

// INV-09: over-budget 429 Retry-After fails immediately (no retry_delay sleep, >86400s cap, slow body trickle)
#[tokio::test]
async fn inv09_over_budget_retry_after_fails_fast() {
    let srv = start().await; srv.fake.accept_token("tok");
    for i in 0..4 {
        let mut cfg = srv.token_config("tok"); cfg.cooldown_budget = Duration::from_millis(20); cfg.retry_delay = Duration::from_millis(350);
        let p = format!("/fast{i}");
        srv.fake.reply("list", &p, Reply::status_hdr(429, "Retry-After", "3600", "wait"));
        let t0 = Instant::now();
        assert!(matches!(Client::new(cfg).unwrap().list(&p).await, Err(Error::RateLimited)) && t0.elapsed() < Duration::from_millis(100));
    }
    let mut bcfg = srv.token_config("tok"); bcfg.cooldown_budget = Duration::from_secs(100_000);
    srv.fake.reply("put", "/big", Reply::status_hdr(429, "Retry-After", "99999999999999999999999", "huge"));
    assert!(matches!(Client::new(bcfg).unwrap().put_bytes("/big", bytes::Bytes::from_static(b"a")).await, Err(Error::RateLimited)));

    let (raw_url, _, h) = raw_tcp_server(vec![vec![
        (Duration::ZERO, b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".to_vec()),
        (Duration::from_millis(250), b"slow".to_vec()),
    ]]).await;
    let mut tcfg = Config::with_token(raw_url.parse().unwrap(), "tok"); tcfg.cooldown_budget = Duration::from_millis(850);
    let err = Client::new(tcfg).unwrap().put_bytes("/slow", bytes::Bytes::from_static(b"x")).await.unwrap_err();
    h.abort();
    assert!(matches!(err, Error::RateLimited), "slow trickle: {err:?}");
}

// INV-11: queued List waiter under list_concurrency=1 wakes immediately on over-budget cooldown
#[tokio::test]
async fn inv11_queued_list_wakes_on_over_budget_cooldown() {
    let srv = start().await; srv.fake.accept_token("tok");
    srv.fake.put("/slow", vec![]); srv.fake.put("/q", vec![]);
    let (arr, rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    srv.fake.reply("list", "/slow", Reply::gate(&arr, &rel, Reply::Pass));
    srv.fake.reply("link", "/trig", Reply::status_hdr(429, "Retry-After", "3600", "slow"));
    let mut cfg = srv.token_config("tok"); cfg.list_concurrency = 1; cfg.max_api_requests = 4; cfg.cooldown_budget = Duration::from_millis(50);
    let c = Client::new(cfg).unwrap();
    let holder = tokio::spawn({ let c = c.clone(); async move { c.list("/slow").await } });
    arr.notified().await;
    let queued = tokio::spawn({ let c = c.clone(); async move { c.list("/q").await } });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(matches!(c.link("/trig").await, Err(Error::RateLimited)));
    let res = tokio::time::timeout(Duration::from_millis(150), queued).await;
    rel.notify_one(); let _ = holder.await;
    assert!(matches!(res, Ok(Ok(Err(Error::RateLimited)))), "got {res:?}");
}

// INV-22: exchange() recognizes newline/HTML-split "object not found" as Error::NotFound
#[tokio::test]
async fn inv22_exchange_cleans_split_not_found_marker() {
    let srv = start().await; srv.fake.accept_token("tok");
    let c = srv.tok_client("tok");
    for (i, msg) in ["failed get objs: object\nnot found", "object <b>not found</b>", "<p>object\t  not\r\nfound</p>"].iter().enumerate() {
        let p = format!("/nf{i}"); srv.fake.reply("list", &p, Reply::code(500, msg));
        let err = c.list(&p).await.unwrap_err();
        assert!(matches!(err, Error::NotFound { .. }) && err.kind() == ErrorKind::NotFound, "msg={msg:?} err={err:?}");
    }
}

// INV-26: stat with stat_recheck_age == ZERO on cold cache lists parent ONLY ONCE on miss
#[tokio::test]
async fn inv26_stat_zero_recheck_age_cold_miss_lists_once() {
    let srv = start().await; srv.fake.accept_token("tok"); srv.fake.put("/cold", vec![file("other", 1)]);
    let mut cfg = srv.token_config("tok"); cfg.stat_recheck_age = Duration::ZERO;
    assert!(matches!(Client::new(cfg).unwrap().stat("/cold/missing").await, Err(Error::NotFound { .. })));
    assert_eq!(srv.fake.hits("list", "/cold"), 1);
}

// INV-28: WireEntry deserializes year 0002 and JSON null modified cleanly
#[tokio::test]
async fn inv28_wire_entry_accepts_year2_and_null_modified() {
    let srv = start().await; srv.fake.accept_token("tok");
    srv.fake.reply("list", "/dates", Reply::ok_data(json!({"content": [
        {"name": "y2", "size": 1, "is_dir": false, "modified": "0002-01-01T00:00:00Z"},
        {"name": "null_m", "size": 2, "is_dir": false, "modified": null},
        {"name": "y0", "size": 3, "is_dir": false, "modified": "0000-01-01T00:00:00Z"},
        {"name": "y9999", "size": 4, "is_dir": false, "modified": "9999-12-31T23:59:59.999999999Z"}
    ], "total": 4})));
    let l = srv.tok_client("tok").list("/dates").await.unwrap();
    assert_eq!((l.entries.len(), l.find("null_m").unwrap().modified, l.find("y0").unwrap().modified), (4, None, None));
}

// INV-30: walk_from and walk_partial_from reject invalid root.path even with empty entries, invoking on_listing 0 times
#[tokio::test]
async fn inv30_walk_from_rejects_invalid_root_path() {
    let srv = start().await; srv.fake.accept_token("tok");
    let c = srv.tok_client("tok");
    let item = Entry { name: "ok.txt".into(), is_dir: false, size: 1, modified: None, sign: String::new(), hashes: BTreeMap::new() };
    for bad in ["/../escape", "/a\\b", "/.", "/a/\0b"] {
        for entries in [vec![], vec![item.clone()]] {
            let root = Arc::new(Listing { path: bad.into(), entries, provider: "F".into(), fetched_at: Instant::now() });
            assert!(matches!(c.walk_from(Arc::clone(&root)).await, Err(Error::InvalidPath { .. })));
            let mut calls = 0;
            let res = c.walk_partial_from(root, |_| calls += 1).await;
            assert!(matches!(res, Err(Error::InvalidPath { .. })) && calls == 0, "bad={bad:?} calls={calls} res={res:?}");
        }
    }
}

// INV-31: login() maps "object not found" to Error::Login and rejects malformed token as non-retryable Error::Protocol
#[tokio::test]
async fn inv31_login_isolates_not_found_and_validates_token() {
    let srv = start().await;
    srv.fake.reply("login", "/", Reply::code(400, "object not found"));
    let err = srv.client().list("/w").await.unwrap_err();
    assert!(matches!(err, Error::Login { .. }) && err.kind() != ErrorKind::NotFound, "got {err:?}");
    srv.fake.reply("login", "/", Reply::ok_data(json!({"token": "bad\ntok"})));
    let b0 = srv.fake.hits("login", "/");
    let err = srv.client().list("/w").await.unwrap_err();
    assert!(matches!(err, Error::Protocol { .. }) && !err.is_retryable(), "got {err:?}");
    assert_eq!((srv.fake.hits("login", "/"), srv.fake.hits("list", "/w")), (b0 + 1, 0));
}
