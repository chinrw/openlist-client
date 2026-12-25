//! Black-box protocol, auth, pagination, cooldown, cache, stat, walk oracle,
//! and INV-09/11/22/26/28/30/31/38 tests.

mod common;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Reply, Rng, Server, USER, ent, gate, ms, pw, raw_tcp, start, tag, u};
use openlist_client::{Auth, Client, Config, Entry, Error, ErrorKind as EK, Listing};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn item(n: &str, is_dir: bool) -> Entry {
    let (name, sign, hashes) = (n.into(), String::new(), BTreeMap::new());
    Entry {
        name,
        is_dir,
        size: 1,
        modified: None,
        sign,
        hashes,
    }
}
fn lr(c: Value, tot: usize) -> Reply {
    Reply::env(200, "ok", json!({"content": c, "total": tot}))
}
fn ck<T>(r: &Result<T, Error>, exp: &str) {
    assert_eq!(tag(r), exp);
}
fn sp_l(c: &Client, p: &'static str) -> tokio::task::JoinHandle<Result<Arc<Listing>, Error>> {
    let x = c.clone();
    tokio::spawn(async move { x.list(p).await })
}
fn r1(s: &Server, e: &str, p: &str, r: Reply) {
    s.rep(e, p, 1, r);
}
fn rn(s: &Server, e: &str, p: &str, n: usize, r: Reply) {
    s.rep(e, p, n, r);
}

#[tokio::test]
async fn auth_and_pagination() {
    let srv = start().await;
    srv.put("/w", vec![ent("a.mp3", false, 1)]);
    let (a, r) = gate();
    r1(&srv, "login", "/", Reply::gate(&a, &r, None));
    let c = srv.cli(pw(), |_| {});
    let x = c.clone();
    let j =
        tokio::spawn(
            async move { futures_util::future::join_all((0..6).map(|_| x.list("/w"))).await },
        );
    a.notified().await;
    r.notify_one();
    assert!(j.await.unwrap().iter().all(Result::is_ok) && srv.st().issued == 1);

    srv.st().tokens.clear();
    let (a, r) = gate();
    r1(&srv, "login", "/", Reply::gate(&a, &r, None));
    c.clear_caches();
    let ps: Vec<_> = (0..5)
        .map(|i| {
            let p = format!("/d{i}");
            srv.put(&p, vec![]);
            p
        })
        .collect();
    let x = c.clone();
    let j =
        tokio::spawn(
            async move { futures_util::future::join_all(ps.iter().map(|p| x.list(p))).await },
        );
    a.notified().await;
    r.notify_one();
    assert!(j.await.unwrap().iter().all(Result::is_ok) && srv.st().issued == 2);
    rn(&srv, "list", "/p1", 2, Reply::env(401, "exp", Value::Null));
    ck(&c.list("/p1").await, "Api");
    assert_eq!(srv.st().issued, 3);

    rn(&srv, "login", "/", 2, Reply::st(500, "flaky"));
    assert!(srv.cli(pw(), |_| {}).list("/w").await.is_ok() && srv.st().issued == 4);
    let bad = Auth::Password {
        username: USER.into(),
        password: "no".into(),
    };
    for auth in [bad, Auth::Token("bad".into()), Auth::Anonymous] {
        ck(&srv.cli(auth, |_| {}).list("/w").await, "Login");
    }
    srv.st().guest = true;
    assert!(srv.cli(Auth::Anonymous, |_| {}).list("/w").await.is_ok() && srv.st().issued == 4);

    srv.st().reqs.clear();
    srv.st().tokens.push("tok".into());
    let pc = srv.tok(|g| g.url = u(format!("{}/openlist", srv.url)));
    let _ = (
        pc.list("/w").await.unwrap(),
        pc.get("/w/a.mp3").await.unwrap(),
    );
    let _ = pc.link("/w/a.mp3").await.unwrap();
    pc.put_bytes("/w/b", Bytes::from_static(b"x"))
        .await
        .unwrap();
    pc.remove("/w", &["a.mp3".into()]).await.unwrap();
    {
        let rq = &srv.st().reqs;
        assert!(rq.len() == 5 && rq.iter().all(|(p, _, _)| p.starts_with("/openlist/api/")));
    }

    // BUG-01: lockout fast-fail + HTTP 429 retry when budget >= pause
    r1(&srv, "login", "/", Reply::env(429, "lock", Value::Null));
    let lc = srv.cli(pw(), |g| g.cooldown_budget = ms(50));
    let b0 = srv.hits("login", "/");
    ck(&lc.list("/w").await, "RateLimited");
    assert!(lc.limits().cooldown >= Duration::from_secs(50));
    ck(&lc.list("/w").await, "RateLimited");
    assert_eq!(srv.hits("login", "/"), b0 + 1);
    r1(&srv, "login", "/", Reply::st(429, "wait"));
    let okc = srv.cli(pw(), |g| {
        g.retry_delay = ms(15);
        g.cooldown_budget = ms(200);
    });
    assert!(okc.list("/w").await.is_ok() && srv.hits("login", "/") == b0 + 3);

    // I-10, I-33, I-34, BUG-04, BUG-05
    let seed = || {
        srv.put(
            "/p",
            (0..5).map(|i| ent(&format!("f{i}"), false, i)).collect(),
        )
    };
    seed();
    let pc = srv.tok(|g| g.per_page = 2);
    assert_eq!(pc.list("/p").await.unwrap().entries.len(), 5);
    srv.st().reqs.clear();
    pc.refresh("/p").await.unwrap();
    let fl: Vec<_> = srv
        .st()
        .reqs
        .iter()
        .filter(|(p, _, _)| p == "/api/fs/list")
        .map(|(_, _, b)| {
            let v: Value = serde_json::from_slice(b).unwrap();
            (v["page"].as_u64().unwrap(), v["refresh"].as_bool().unwrap())
        })
        .collect();
    assert_eq!(fl, [(1, true), (2, false), (3, false)]);
    r1(&srv, "list", "/p", Reply::st(502, "gw"));
    ck(&pc.refresh("/p").await, "Http");
    assert_eq!(srv.hits("list", "/p"), 7);

    pc.clear_caches();
    let h1 = Reply::Hook(Arc::new(|s| {
        s.tree.remove("/p");
    }));
    let h2 = Reply::Hook(Arc::new(|s| {
        s.tree.get_mut("/p").unwrap().push(ent("x", false, 1))
    }));
    for rep in [h1, h2, lr(json!([]), 5)] {
        seed();
        r1(&srv, "list", "/p", Reply::Pass);
        r1(&srv, "list", "/p", rep);
        let e = pc.list("/p").await.unwrap_err();
        assert!(matches!(e, Error::Incomplete { .. }) && e.kind() == EK::Unavailable);
    }
    r1(&srv, "list", "/n0", lr(Value::Null, 0));
    r1(&srv, "list", "/n2", lr(Value::Null, 2));
    assert!(pc.list("/n0").await.unwrap().entries.is_empty());
    ck(&pc.list("/n2").await, "Incomplete");

    for b in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        r1(
            &srv,
            "list",
            "/bad",
            lr(json!([{"name": b, "size": 1, "is_dir": false}]), 1),
        );
        ck(&pc.list("/bad").await, "InvalidPath");
    }
    srv.put("/bad", vec![ent("ok", false, 1)]);
    assert_eq!(pc.list("/bad").await.unwrap().entries[0].name, "ok");
    let n1 = json!({"name": "a", "size": -1, "is_dir": false});
    let bt = json!({"name": "a", "size": 1, "is_dir": false, "modified": "bad"});
    for (p, o) in [("/neg", n1), ("/bt", bt)] {
        r1(&srv, "list", p, lr(json!([o]), 1));
        ck(&pc.list(p).await, "Protocol");
    }
    let mt = json!({"name":"h","size":7,"is_dir":false,"modified":"0001-01-01T00:00:00Z","hash_info":{"md5":"a"}});
    r1(&srv, "list", "/m", lr(json!([mt]), 1));
    let m = pc.list("/m").await.unwrap();
    assert_eq!(
        (m.entries[0].modified, m.entries[0].hashes["md5"].as_str()),
        (None, "a")
    );

    r1(
        &srv,
        "list",
        "/r",
        Reply::loc(302, format!("{}/files/s", srv.url)),
    );
    r1(&srv, "list", "/u", Reply::env(403, "no", Value::Null));
    rn(&srv, "list", "/t", 2, Reply::st(502, "gw"));
    srv.put("/t", vec![]);
    r1(&srv, "list", "/j", Reply::st(200, "SEC_JSON{"));
    ck(&pc.list("/r").await, "Http");
    assert_eq!(
        (
            pc.list("/u").await.unwrap_err().kind(),
            srv.hits("list", "/u")
        ),
        (EK::Upstream, 1)
    );
    assert!(pc.list("/t").await.is_ok() && srv.hits("list", "/t") == 3);
    assert!(!format!("{:?}", pc.list("/j").await.unwrap_err()).contains("SEC_JSON"));
}

#[tokio::test]
async fn size_caps_cooldown_and_cache() {
    let ok = br#"{"code":200,"message":"ok","data":{"content":[],"total":0}}"#;
    let hd = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", ok.len());
    let fix = vec![(ms(0), [hd.as_bytes(), ok].concat())];
    let mut chk = vec![(
        ms(0),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
    )];
    for ch in [&ok[..15], &ok[15..35], &ok[35..]] {
        chk.push((
            ms(0),
            [format!("{:x}\r\n", ch.len()).as_bytes(), ch, b"\r\n"].concat(),
        ));
    }
    chk.push((ms(0), b"0\r\n\r\n".to_vec()));
    let (ru, _) = raw_tcp(vec![fix.clone(), fix, chk.clone(), chk]).await;
    for (lim, exp) in [
        (ok.len(), true),
        (ok.len() - 1, false),
        (ok.len(), true),
        (ok.len() - 1, false),
    ] {
        let mut cfg = Config::with_token(u(&ru), "tok");
        cfg.max_response_bytes = lim;
        assert_eq!(Client::new(cfg).unwrap().list("/x").await.is_ok(), exp);
    }
    // BUG-06: oversized chunked stream stops early without draining remaining chunks
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, sent) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
    let sc = sent.clone();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = s.read(&mut [0u8; 4096]).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n80\r\n")
            .await;
        let _ = s.write_all(&[b'x'; 128]).await;
        for _ in 0..200 {
            if s.write_all(b"\r\n8000\r\n").await.is_err() {
                break;
            }
            if s.write_all(&[b'y'; 32768]).await.is_err() {
                break;
            }
            sc.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut ec = Config::with_token(u(format!("http://{addr}")), "tok");
    ec.max_response_bytes = 64;
    ck(&Client::new(ec).unwrap().list("/x").await, "Protocol");
    tokio::time::sleep(ms(20)).await;
    assert!(sent.load(Ordering::SeqCst) < 200);

    let srv = start().await;
    for d in ["/a", "/b", "/d", "/th"] {
        srv.put(d, vec![]);
    }
    let c = srv.tok(|g| {
        (g.retry_delay, g.cooldown_budget, g.listing_ttl) = (ms(15), ms(200), ms(0));
        g.list_concurrency = 2;
    });
    r1(&srv, "list", "/a", Reply::st(429, "slow"));
    assert!(c.list("/a").await.is_ok());
    let (a, r) = gate();
    r1(
        &srv,
        "list",
        "/d",
        Reply::gate(&a, &r, Some(Reply::ra(429, "300"))),
    );
    let c2 = srv.tok(|g| {
        (g.retry_delay, g.cooldown_budget) = (ms(200), ms(300));
    });
    let inf = tokio::spawn({
        let x = c2.clone();
        async move { x.refresh("/d").await }
    });
    a.notified().await;
    r1(&srv, "list", "/a", Reply::st(429, "short"));
    ck(&c2.refresh("/a").await, "Http");
    let w = sp_l(&c2, "/b");
    tokio::time::sleep(ms(15)).await;
    let t0 = Instant::now();
    r.notify_one();
    ck(&w.await.unwrap(), "RateLimited");
    assert!(t0.elapsed() < ms(120));
    ck(&inf.await.unwrap(), "RateLimited");
    rn(&srv, "list", "/a", 3, Reply::ra(503, "301"));
    ck(&c.list("/a").await, "RateLimited");
    rn(&srv, "login", "/", 3, Reply::ra(429, "301"));
    ck(
        &srv.cli(pw(), |g| g.cooldown_budget = ms(50))
            .list("/a")
            .await,
        "RateLimited",
    );

    let c3 = srv.tok(|g| {
        (g.list_concurrency, g.listing_ttl) = (2, ms(0));
    });
    rn(&srv, "list", "/th", 3, Reply::env(500, "bare", Value::Null));
    assert!(c3.list("/th").await.is_err() && c3.limits().list_window == 2);
    rn(
        &srv,
        "list",
        "/th",
        3,
        Reply::env(500, "770004 访问频繁", Value::Null),
    );
    assert!(c3.list("/th").await.is_err() && c3.limits().list_window == 1);
    for _ in 0..20 {
        c3.list("/th").await.unwrap();
    }
    assert_eq!(
        (c3.limits().list_window, c3.limits().link_rate),
        (2, 1000.0)
    );
    let (a2, r2) = gate();
    r1(&srv, "list", "/th", Reply::gate(&a2, &r2, None));
    let c4 = srv.tok(|g| g.list_concurrency = 1);
    let h = sp_l(&c4, "/th");
    a2.notified().await;
    h.abort();
    let _ = h.await;
    assert!(c4.list("/b").await.is_ok());

    srv.put("/w", vec![ent("a", false, 1)]);
    srv.put("/x", vec![ent("b", false, 2)]);
    let cc = srv.tok(|g| {
        (g.listing_cache_capacity, g.stat_recheck_age) = (1, ms(30));
    });
    for p in ["/w", "/w/", "w//"] {
        cc.list(p).await.unwrap();
    }
    cc.invalidate_listing("/../bad");
    assert_eq!(srv.hits("list", "/w"), 1);
    let _ = (cc.list("/x").await.unwrap(), cc.list("/w").await.unwrap());
    assert_eq!(srv.hits("list", "/w"), 2);
    let (a, r) = gate();
    r1(&srv, "list", "/w", Reply::gate(&a, &r, None));
    cc.invalidate_listing("/w");
    let inf = sp_l(&cc, "/w");
    a.notified().await;
    cc.clear_caches();
    r.notify_one();
    let _ = inf.await.unwrap();
    cc.list("/w").await.unwrap();
    assert_eq!((srv.hits("list", "/w"), srv.hits("list", "/")), (4, 0));
    assert!(cc.stat("/").await.unwrap().is_dir);
    ck(&cc.stat("/w/m").await, "NotFound");
    assert_eq!(srv.hits("list", "/w"), 4);
    tokio::time::sleep(ms(35)).await;
    srv.st()
        .tree
        .get_mut("/w")
        .unwrap()
        .push(ent("late", false, 9));
    let rs = futures_util::future::join_all((0..6).map(|_| cc.stat("/w/late"))).await;
    assert!(rs.into_iter().all(|x| x.unwrap().size == 9) && srv.hits("list", "/w") == 5);
    let (mut rng, c5) = (Rng::new(), srv.tok(|_| {}));
    for sz in [0usize, 1, 63, 64, 65, 130] {
        let dp = format!("/s{sz}");
        let es = (0..sz)
            .map(|i| {
                let n = format!("n{}", rng.usize((sz / 2).max(1)));
                json!({"name": n, "size": i, "is_dir": false, "sign": format!("s{i}")})
            })
            .collect();
        srv.put(&dp, es);
        let l = c5.list(&dp).await.unwrap();
        for pr in [0, sz / 3, sz / 2, sz + 5] {
            let n = format!("n{pr}");
            assert_eq!(
                c5.stat(&format!("{dp}/{n}")).await.ok().as_ref(),
                l.find(&n)
            );
        }
    }
}

#[tokio::test]
async fn walk_oracle_and_inv() {
    let (srv, mut rng) = (start().await, Rng::new());
    for _ in 0..5 {
        srv.reset();
        let (mut tree, mut fails) = (HashMap::<String, Vec<Value>>::new(), HashSet::new());
        let mut build = vec![("/r".to_owned(), 0usize)];
        while let Some((d, depth)) = build.pop() {
            let mut es: Vec<Value> = Vec::new();
            for i in 0..rng.usize(5) {
                let f = es
                    .first()
                    .and_then(|v| v["name"].as_str())
                    .unwrap_or("e0")
                    .to_owned();
                let nm = if i > 0 && rng.usize(4) == 0 {
                    f
                } else {
                    format!("e{i}")
                };
                let is_dir = depth < 2 && rng.next() & 1 == 1;
                es.push(ent(&nm, is_dir, (i + 1) as u64));
                let ch = format!("{d}/{nm}");
                if is_dir && !tree.contains_key(&ch) {
                    if rng.usize(5) == 0 {
                        fails.insert(ch);
                    } else {
                        tree.insert(ch.clone(), vec![]);
                        build.push((ch, depth + 1));
                    }
                }
            }
            tree.insert(d, es);
        }
        tree.iter().for_each(|(k, v)| srv.put(k, v.clone()));
        fails
            .iter()
            .for_each(|f| rn(&srv, "list", f, 4, Reply::env(403, "no", Value::Null)));
        let (mut ee, mut ea, mut ef, mut el) = (vec![], vec![], vec![], vec![]);
        let mut q = VecDeque::from(["/r".to_owned()]);
        while let Some(d) = q.pop_front() {
            if fails.contains(&d) {
                ef.push(d);
                continue;
            }
            el.push(d.clone());
            let mut cnt: BTreeMap<&str, usize> = BTreeMap::new();
            tree[&d]
                .iter()
                .for_each(|e| *cnt.entry(e["name"].as_str().unwrap()).or_default() += 1);
            cnt.iter()
                .filter(|&(_, k)| *k > 1)
                .for_each(|(n, _)| ea.push(format!("{d}/{n}")));
            for e in &tree[&d] {
                let n = e["name"].as_str().unwrap();
                if cnt[n] == 1 {
                    let p = format!("{d}/{n}");
                    if e["is_dir"].as_bool().unwrap() {
                        q.push_back(p.clone());
                    }
                    ee.push(p);
                }
            }
        }
        ee.sort();
        ea.sort();
        ef.sort();
        el.sort();
        let c = srv.tok(|g| g.list_concurrency = 2);
        let mut seen = Vec::new();
        let pwalk = c
            .walk_partial("/r", |l| seen.push(l.path.clone()))
            .await
            .unwrap();
        seen.sort();
        let ge: Vec<_> = pwalk.entries.iter().map(|e| e.path.clone()).collect();
        let gf: Vec<_> = pwalk.failed.iter().map(|(p, _)| p.clone()).collect();
        assert_eq!(
            (ge, gf, &pwalk.ambiguous, &seen),
            (ee, ef.clone(), &ea, &el)
        );
        assert!(pwalk.is_complete() == (ef.is_empty() && ea.is_empty()) && srv.st().peak <= 2);
        if !fails.is_empty() {
            assert!(c.walk("/r").await.is_err());
        } else {
            assert!(
                c.walk("/r")
                    .await
                    .unwrap()
                    .windows(2)
                    .all(|w| w[0].path <= w[1].path)
            );
        }
    }
    srv.reset();
    srv.put("/dup", vec![ent("sub", true, 0), ent("sub", true, 0)]);
    srv.put("/dup/sub", vec![ent("f", false, 1)]);
    let tc = srv.tok(|_| {});
    assert_eq!(
        (
            tc.walk("/dup").await.unwrap().len(),
            srv.hits("list", "/dup/sub")
        ),
        (3, 1)
    );
    assert_eq!(
        tc.walk_partial("/miss", |_| {}).await.unwrap().failed.len(),
        1
    );
    r1(&srv, "list", "/stop", Reply::ra(429, "300"));
    ck(
        &srv.tok(|g| g.cooldown_budget = ms(50))
            .walk_partial("/stop", |_| {})
            .await,
        "RateLimited",
    );
    ck(
        &srv.cli(Auth::Token("bad".into()), |_| {})
            .walk_partial("/stop", |_| {})
            .await,
        "Login",
    );
    let es: Vec<_> = (0..2000)
        .flat_map(|i| [item(&format!("d{i}"), false), item(&format!("d{i}"), false)])
        .collect();
    let (mut n, path, provider, fetched_at) = (0, "/big".into(), "F".into(), Instant::now());
    let pwalk = tc
        .walk_partial_from(
            Arc::new(Listing {
                path,
                entries: es,
                provider,
                fetched_at,
            }),
            |_| n += 1,
        )
        .await
        .unwrap();
    assert!(
        n == 1 && pwalk.entries.is_empty() && pwalk.ambiguous.len() == 2000 && !pwalk.is_complete()
    );

    // INV-09
    for i in 0..4 {
        let p = format!("/f{i}");
        r1(&srv, "list", &p, Reply::ra(429, "3600"));
        let c = srv.tok(|g| {
            (g.cooldown_budget, g.retry_delay) = (ms(20), ms(350));
        });
        let t0 = Instant::now();
        ck(&c.list(&p).await, "RateLimited");
        assert!(t0.elapsed() < ms(100));
    }
    r1(
        &srv,
        "put",
        "/big",
        Reply::ra(429, "99999999999999999999999"),
    );
    let bc = srv.tok(|g| g.cooldown_budget = Duration::from_secs(100_000));
    ck(
        &bc.put_bytes("/big", Bytes::from_static(b"a")).await,
        "RateLimited",
    );
    let (ru, _) = raw_tcp(vec![vec![
        (
            ms(0),
            b"HTTP/1.1 429 X\r\nRetry-After: 1\r\nContent-Length: 4\r\n\r\n".to_vec(),
        ),
        (ms(250), b"slow".to_vec()),
    ]])
    .await;
    let mut tcfg = Config::with_token(u(&ru), "tok");
    tcfg.cooldown_budget = ms(850);
    ck(
        &Client::new(tcfg)
            .unwrap()
            .put_bytes("/s", Bytes::from_static(b"x"))
            .await,
        "RateLimited",
    );

    // INV-11, INV-22, INV-26, INV-28, INV-30, INV-31
    srv.put("/slow", vec![]);
    srv.put("/q", vec![]);
    let (a, r) = gate();
    r1(&srv, "list", "/slow", Reply::gate(&a, &r, None));
    r1(&srv, "link", "/trig", Reply::ra(429, "3600"));
    let ic = srv.tok(|g| {
        (g.list_concurrency, g.max_api_requests, g.cooldown_budget) = (1, 4, ms(50));
    });
    let h = sp_l(&ic, "/slow");
    a.notified().await;
    let q = sp_l(&ic, "/q");
    tokio::time::sleep(ms(20)).await;
    ck(&ic.link("/trig").await, "RateLimited");
    ck(
        &tokio::time::timeout(ms(150), q).await.unwrap().unwrap(),
        "RateLimited",
    );
    r.notify_one();
    let _ = h.await;
    let nfm = [
        "object\nnot found",
        "object <b>not found</b>",
        "<p>object\t not\r\nfound</p>",
    ];
    for (i, msg) in nfm.iter().enumerate() {
        let p = format!("/nf{i}");
        r1(&srv, "list", &p, Reply::env(500, msg, Value::Null));
        assert_eq!(tc.list(&p).await.unwrap_err().kind(), EK::NotFound);
    }
    srv.put("/cold", vec![ent("o", false, 1)]);
    ck(
        &srv.tok(|g| g.stat_recheck_age = ms(0))
            .stat("/cold/m")
            .await,
        "NotFound",
    );
    assert_eq!(srv.hits("list", "/cold"), 1);
    let dts = json!([
        {"name": "y2", "size": 1, "is_dir": false, "modified": "0002-01-01T00:00:00Z"},
        {"name": "n", "size": 2, "is_dir": false, "modified": null},
        {"name": "y0", "size": 3, "is_dir": false, "modified": "0000-01-01T00:00:00Z"},
        {"name": "y9", "size": 4, "is_dir": false, "modified": "9999-12-31T23:59:59.999999999Z"},
    ]);
    r1(&srv, "list", "/dt", lr(dts, 4));
    let l = tc.list("/dt").await.unwrap();
    assert!(l.entries.len() == 4 && l.find("n").unwrap().modified.is_none());
    assert!(l.find("y0").unwrap().modified.is_none());
    for bad in ["/../esc", "/a\\b", "/.", "/a/\0b"] {
        for entries in [vec![], vec![item("ok", false)]] {
            let (path, provider, fetched_at) = (bad.into(), "F".into(), Instant::now());
            let root = Arc::new(Listing {
                path,
                entries,
                provider,
                fetched_at,
            });
            let mut n = 0;
            ck(&tc.walk_from(root.clone()).await, "InvalidPath");
            ck(&tc.walk_partial_from(root, |_| n += 1).await, "InvalidPath");
            assert_eq!(n, 0);
        }
    }
    r1(
        &srv,
        "login",
        "/",
        Reply::env(400, "object not found", Value::Null),
    );
    let el = srv.cli(pw(), |_| {}).list("/w").await.unwrap_err();
    assert!(matches!(el, Error::Login { .. }) && el.kind() != EK::NotFound);
    r1(
        &srv,
        "login",
        "/",
        Reply::env(200, "ok", json!({"token": "bad\ntok"})),
    );
    let (b0, w0) = (srv.hits("login", "/"), srv.hits("list", "/w"));
    let ep = srv.cli(pw(), |_| {}).list("/w").await.unwrap_err();
    assert!(matches!(ep, Error::Protocol { .. }) && !ep.is_retryable());
    assert_eq!(
        (srv.hits("login", "/"), srv.hits("list", "/w")),
        (b0 + 1, w0)
    );
}

#[tokio::test(start_paused = true)]
async fn inv38_cumulative_cooldown_budget() {
    let srv = start().await;
    rn(&srv, "list", "/c38", 3, Reply::ra(429, "1"));
    let c = srv.tok(|g| {
        g.cooldown_budget = ms(1500);
        g.retry_delay = Duration::from_secs(10);
    });
    ck(&c.list("/c38").await, "RateLimited");
    assert!(srv.hits("list", "/c38") <= 2);
}
