//! Black-box `put_bytes` & `remove` tests: header encoding, single-attempt
//! safety, auth matrix, shared mutate pacing, and exact cache invalidation.

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Reply, Rng, ent, gate, ms, pw, raw_tcp, start, tag, u};
use openlist_client::{Auth, Client, Config, path};
use serde_json::{Value, json};

#[tokio::test]
async fn put_encoding_and_binary_fuzz() {
    let (srv, mut rng) = (start().await, Rng::new());
    let c = srv.tok(|_| {});
    let ps = [
        "/d/海报 1+%23.jpg",
        "d//s/%2e%2e/a b#c+d",
        "/d/l\r\nb.bin",
        "/r.bin",
        "/a/...",
        "/a/.h",
    ];
    for (i, raw) in ps.iter().enumerate() {
        let len = if i == 0 { 0 } else { 1 + rng.usize(4096) };
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        srv.st().reqs.clear();
        let norm = path::normalize(raw).unwrap();
        if i == 1 {
            srv.rep(
                "put",
                &norm,
                1,
                Reply::env(200, "ok", json!({"task": {"id": "1"}})),
            );
        }
        c.put_bytes(raw, Bytes::from(data.clone())).await.unwrap();
        let (_, hs, body) = srv.st().reqs.pop().unwrap();
        let fp = hs["file-path"].to_str().unwrap();
        assert!(fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'%'));
        let dec = percent_encoding::percent_decode_str(fp)
            .decode_utf8()
            .unwrap();
        assert!(dec == norm && body == data);
    }
}

#[tokio::test]
async fn mutation_safety_auth_and_pacing() {
    let (srv, b1) = (start().await, Bytes::from_static(b"1"));
    srv.put("/w", vec![ent("a", false, 1), ent("b", false, 2)]);
    let c = srv.cli(pw(), |_| {});
    for b in ["/", "/a/../b", "/a\\b", "/a/\0b"] {
        assert_eq!(tag(&c.put_bytes(b, Bytes::new()).await), "InvalidPath");
    }
    for b in ["", ".", "..", "x/y", "a\\b", "a\0b"] {
        assert_eq!(
            tag(&c.remove("/w", &["a".into(), b.into()]).await),
            "InvalidPath"
        );
    }
    c.remove("/w", &[]).await.unwrap();
    assert!(srv.st().reqs.is_empty());

    // BUG-19: non-401 failures send once (HTTP 502, API 500, dropped TCP reply)
    srv.rep("put", "/w/f", 1, Reply::st(502, "gw"));
    srv.rep("remove", "/w", 1, Reply::env(500, "e", Value::Null));
    assert_eq!(tag(&c.put_bytes("/w/f", b1.clone()).await), "Http");
    assert_eq!(tag(&c.remove("/w", &["a".into()]).await), "Api");
    assert_eq!((srv.hits("put", "/w/f"), srv.hits("remove", "/w")), (1, 1));
    let (ru, rh) = raw_tcp(vec![vec![(Duration::ZERO, vec![])]]).await;
    let rc = Client::new(Config::with_token(u(&ru), "tok")).unwrap();
    assert_eq!(tag(&rc.put_bytes("/w/l", b1.clone()).await), "Transport");
    assert_eq!(tag(&rc.remove("/w", &["a".into()]).await), "Transport");
    assert_eq!(rh.load(Ordering::SeqCst), 2);

    // BUG-19: 401 auth matrix (Password relogin once + persistent, Token, Anonymous)
    srv.st().tokens.clear();
    c.put_bytes("/w/re", b1.clone()).await.unwrap();
    let issued = srv.st().issued;
    assert_eq!((issued, srv.hits("put", "/w/re")), (2, 2));
    srv.st().tokens.clear();
    c.remove("/w", &["a".into()]).await.unwrap();
    srv.rep("put", "/w/p", 2, Reply::env(401, "x", Value::Null));
    assert_eq!(tag(&c.put_bytes("/w/p", b1.clone()).await), "Api");
    let issued = srv.st().issued;
    assert_eq!((issued, srv.hits("put", "/w/p")), (4, 2));
    for auth in [Auth::Token("bad".into()), Auth::Anonymous] {
        let bc = srv.cli(auth, |_| {});
        assert_eq!(tag(&bc.put_bytes("/w/n", b1.clone()).await), "Login");
        assert_eq!(tag(&bc.remove("/w", &["b".into()]).await), "Login");
    }
    assert_eq!(srv.st().issued, 4);

    // BUG-15: over-budget 429/503 -> RateLimited
    for st in [429u16, 503] {
        let oc = srv.cli(pw(), |g| g.cooldown_budget = ms(50));
        srv.rep("put", "/w/r", 1, Reply::ra(st, "301"));
        srv.rep("remove", "/w", 1, Reply::ra(st, "301"));
        assert_eq!(tag(&oc.put_bytes("/w/r", b1.clone()).await), "RateLimited");
        assert_eq!(tag(&oc.remove("/w", &["b".into()]).await), "RateLimited");
    }

    // Shared mutate_rate pacing & throttle isolation
    srv.st().replies.clear();
    srv.st().tokens.push("tok".into());
    let mc = srv.tok(|g| g.mutate_rate = 20.0);
    let t0 = Instant::now();
    mc.put_bytes("/w/m", b1.clone()).await.unwrap();
    mc.remove("/w", &["b".into()]).await.unwrap();
    assert!(t0.elapsed() >= ms(40));
    srv.rep("put", "/w/b", 1, Reply::st(502, "gw"));
    let th = Reply::env(500, "770004 访问上限", Value::Null);
    srv.rep("put", "/w/t", 1, th);
    assert!(mc.put_bytes("/w/b", b1.clone()).await.is_err());
    assert_eq!(mc.limits().mutate_rate, 20.0);
    assert!(mc.put_bytes("/w/t", b1).await.is_err());
    let l = mc.limits();
    assert_eq!((l.mutate_rate, l.link_rate), (10.0, 1000.0));
}

#[tokio::test]
async fn mutation_invalidation_oracle() {
    let (srv, b1) = (start().await, Bytes::from_static(b"x"));
    for (dp, pfx) in [("/w", "/w"), ("/", "")] {
        for mode in 0..6 {
            srv.reset();
            let mut es = ["w", "sub", "sub2"].map(|n| ent(n, true, 0)).to_vec();
            es.extend([ent("a", false, 1), ent("a2", false, 2)]);
            srv.put("/", es.clone());
            srv.put("/w", es);
            for d in ["/sub", "/sub2", "/w/sub", "/w/sub2"] {
                srv.put(d, vec![ent("c", false, 1)]);
            }
            let (c, put) = (srv.tok(|_| {}), mode < 3);
            let p = |n: &str| format!("{pfx}/{n}");
            let (tf, sf, td, tc) = (p("a"), p("a2"), p("sub"), p("sub/c"));
            let (sd, sc) = (p("sub2"), p("sub2/c"));
            for d in [dp, &td, &sd] {
                c.list(d).await.unwrap();
            }
            for f in [&tf, &sf, &tc, &sc] {
                c.link(f).await.unwrap();
            }
            let (ep, k) = if put { ("put", &*tf) } else { ("remove", dp) };
            let op = |c: Client, t: String, d: String, b: Bytes| async move {
                if put {
                    c.put_bytes(&t, b).await
                } else {
                    c.remove(&d, &["sub".into()]).await
                }
            };
            if mode % 3 == 2 {
                let (a, r) = gate();
                srv.rep(ep, k, 1, Reply::gate(&a, &r, None));
                let task = tokio::spawn(op(c.clone(), tf.clone(), dp.into(), b1.clone()));
                a.notified().await;
                task.abort();
                let _ = task.await;
            } else {
                if mode % 3 == 1 {
                    srv.rep(ep, k, 1, Reply::st(502, "f"));
                }
                let res = op(c.clone(), tf.clone(), dp.into(), b1.clone()).await;
                assert_eq!(res.is_ok(), mode % 3 == 0);
            }
            let _ = (c.list(dp).await, c.list(&sd).await);
            let _ = (c.link(&sf).await, c.link(&sc).await);
            assert_eq!((srv.hits("list", dp), srv.hits("list", &sd)), (2, 1));
            assert_eq!((srv.hits("link", &sf), srv.hits("link", &sc)), (1, 1));
            if put {
                let _ = c.link(&tf).await;
                assert_eq!(srv.hits("link", &tf), 2);
            } else {
                let _ = (c.list(&td).await, c.link(&tc).await);
                assert_eq!((srv.hits("list", &td), srv.hits("link", &tc)), (2, 2));
            }
        }
    }
}
