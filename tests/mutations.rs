//! Black-box `put_bytes` & `remove`: encoding, no-retry, auth, pacing, invalidation.

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Reply, Rng, ck, ent, gate, ms, pw, raw_tcp, start, u};
use openlist_client::{Auth, Client, Config, Error, MoveOutcome, path};
use serde_json::{Value, json};

#[tokio::test]
async fn put_encoding_and_safety() {
    let (srv, mut rng, b1) = (start().await, Rng::new(), Bytes::from_static(b"1"));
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
            srv.r1(
                "put",
                &norm,
                Reply::env(200, "ok", json!({"task": {"id": "1"}})),
            );
        }
        c.put_bytes(raw, Bytes::from(data.clone())).await.unwrap();
        let (_, hs, body) = srv.st().reqs.pop().unwrap();
        let fp = hs["file-path"].to_str().unwrap();
        let dec = percent_encoding::percent_decode_str(fp)
            .decode_utf8()
            .unwrap();
        assert!(
            fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'%')
                && dec == norm
                && body == data
        );
    }
    srv.put("/w", vec![ent("a", false, 1), ent("b", false, 2)]);
    let c = srv.cli(pw(), |_| {});
    for b in ["/", "/a/../b", "/a\\b", "/a/\0b"] {
        ck(&c.put_bytes(b, Bytes::new()).await, "InvalidPath");
    }
    for b in ["", ".", "..", "x/y", "a\\b", "a\0b"] {
        ck(
            &c.remove("/w", &["a".into(), b.into()]).await,
            "InvalidPath",
        );
    }
    c.remove("/w", &[]).await.unwrap();
    assert!(srv.st().reqs.is_empty());

    srv.r1("put", "/w/f", Reply::st(502, "gw"));
    srv.r1("remove", "/w", Reply::env(500, "e", Value::Null));
    ck(&c.put_bytes("/w/f", b1.clone()).await, "Http");
    ck(&c.remove("/w", &["a".into()]).await, "Api");
    assert_eq!((srv.hits("put", "/w/f"), srv.hits("remove", "/w")), (1, 1));
    let (ru, rh) = raw_tcp(vec![vec![(Duration::ZERO, vec![])]]).await;
    let rc = Client::new(Config::with_token(u(&ru), "tok")).unwrap();
    ck(&rc.put_bytes("/w/l", b1.clone()).await, "Transport");
    ck(&rc.remove("/w", &["a".into()]).await, "Transport");
    assert_eq!(rh.load(Ordering::SeqCst), 2);

    srv.st().tokens.clear();
    c.put_bytes("/w/re", b1.clone()).await.unwrap();
    let issued = srv.st().issued;
    assert_eq!((issued, srv.hits("put", "/w/re")), (2, 2));
    srv.st().tokens.clear();
    c.remove("/w", &["a".into()]).await.unwrap();
    srv.rn("put", "/w/p", 2, Reply::env(401, "x", Value::Null));
    ck(&c.put_bytes("/w/p", b1.clone()).await, "Api");
    let issued = srv.st().issued;
    assert_eq!((issued, srv.hits("put", "/w/p")), (4, 2));
    for auth in [Auth::Token("bad".into()), Auth::Anonymous] {
        let bc = srv.cli(auth, |_| {});
        ck(&bc.put_bytes("/w/n", b1.clone()).await, "Login");
        ck(&bc.remove("/w", &["b".into()]).await, "Login");
    }
    assert_eq!(srv.st().issued, 4);
    for st in [429u16, 503] {
        let oc = srv.cli(pw(), |g| g.cooldown_budget = ms(50));
        srv.r1("put", "/w/r", Reply::ra(st, "301"));
        srv.r1("remove", "/w", Reply::ra(st, "301"));
        ck(&oc.put_bytes("/w/r", b1.clone()).await, "RateLimited");
        ck(&oc.remove("/w", &["b".into()]).await, "RateLimited");
    }
    srv.st().replies.clear();
    srv.st().tokens.push("tok".into());
    let mc = srv.tok(|g| g.mutate_rate = 20.0);
    let t0 = Instant::now();
    mc.put_bytes("/w/m", b1.clone()).await.unwrap();
    mc.remove("/w", &["b".into()]).await.unwrap();
    assert!(t0.elapsed() >= ms(40));
    srv.r1("put", "/w/b", Reply::st(502, "gw"));
    srv.r1(
        "put",
        "/w/t",
        Reply::env(500, "770004 访问上限", Value::Null),
    );
    assert!(mc.put_bytes("/w/b", b1.clone()).await.is_err() && mc.limits().mutate_rate == 20.0);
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
                srv.r1(ep, k, Reply::gate(&a, &r, None));
                let task = tokio::spawn(op(c.clone(), tf.clone(), dp.into(), b1.clone()));
                a.notified().await;
                task.abort();
                let _ = task.await;
            } else {
                if mode % 3 == 1 {
                    srv.r1(ep, k, Reply::st(502, "f"));
                }
                assert_eq!(
                    op(c.clone(), tf.clone(), dp.into(), b1.clone())
                        .await
                        .is_ok(),
                    mode % 3 == 0
                );
            }
            let _ = (
                c.list(dp).await,
                c.list(&sd).await,
                c.link(&sf).await,
                c.link(&sc).await,
            );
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

#[tokio::test]
async fn mkdir_move_rename_wire_outcomes_and_validation() {
    let srv = start().await;
    srv.put("/", vec![ent("src", true, 0), ent("dst", true, 0)]);
    srv.put(
        "/src",
        vec![ent("a", false, 1), ent("b", true, 0), ent("sub", true, 0)],
    );
    srv.put("/src/b", vec![ent("inner", false, 2)]);
    srv.put("/src/sub", vec![ent("x", false, 3)]);
    srv.put("/dst", vec![]);
    let c = srv.tok(|_| {});

    // 1. mkdir normalizes path and sends {"path": ...}
    srv.st().reqs.clear();
    c.mkdir("//dst//nested/").await.unwrap();
    let (rp, _, body) = srv.st().reqs.pop().unwrap();
    assert_eq!(rp, "/api/fs/mkdir");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"path": "/dst/nested"})
    );
    assert!(c.list("/dst").await.unwrap().find("nested").is_some());

    // 2. move_entries wire payload & Immediate vs Queued vs Protocol outcomes
    srv.st().reqs.clear();
    let out = c
        .move_entries("//src/", "/dst//", &["a".into()])
        .await
        .unwrap();
    assert_eq!(out, MoveOutcome::Immediate);
    let (rp, _, body) = srv.st().reqs.pop().unwrap();
    assert_eq!(rp, "/api/fs/move");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"src_dir": "/src", "dst_dir": "/dst", "names": ["a"]})
    );
    assert!(c.list("/dst").await.unwrap().find("a").is_some());

    srv.r1(
        "move",
        "/src",
        Reply::env(200, "ok", json!({"message": "ok", "tasks": []})),
    );
    assert_eq!(
        c.move_entries("/src", "/dst", &["b".into()]).await.unwrap(),
        MoveOutcome::Immediate
    );
    srv.r1(
        "move",
        "/src",
        Reply::env(
            200,
            "ok",
            json!({"tasks": [{"id": "task-1"}, {"id": "task-2"}]}),
        ),
    );
    assert_eq!(
        c.move_entries("/src", "/dst", &["b".into()]).await.unwrap(),
        MoveOutcome::Queued {
            task_ids: vec!["task-1".into(), "task-2".into()],
        }
    );
    srv.r1(
        "move",
        "/src",
        Reply::env(200, "ok", json!({"tasks": [{"id": ""}]})),
    );
    ck(
        &c.move_entries("/src", "/dst", &["b".into()]).await,
        "Protocol",
    );

    // Sibling prefix "/src/sub2" is NOT a descendant of "/src/sub" and must be allowed
    srv.put("/src/sub2", vec![]);
    assert_eq!(
        c.move_entries("/src", "/src/sub2", &["sub".into()])
            .await
            .unwrap(),
        MoveOutcome::Immediate
    );

    // 3. rename wire payload
    srv.st().reqs.clear();
    c.rename("//dst//a", "a-new").await.unwrap();
    let (rp, _, body) = srv.st().reqs.pop().unwrap();
    assert_eq!(rp, "/api/fs/rename");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"path": "/dst/a", "name": "a-new"})
    );
    assert!(c.list("/dst").await.unwrap().find("a-new").is_some());

    // 4. Path validation & client-side no-ops
    for bad in ["/", "/a/../b", "/a\\b", "/a/\0b"] {
        ck(&c.mkdir(bad).await, "InvalidPath");
        ck(&c.rename(bad, "x").await, "InvalidPath");
    }
    for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        ck(&c.rename("/dst/a-new", bad).await, "InvalidPath");
        ck(
            &c.move_entries("/src", "/dst", &[bad.into()]).await,
            "InvalidPath",
        );
    }
    // Duplicate names & self/descendant destination rejected
    ck(
        &c.move_entries("/src", "/dst", &["b".into(), "b".into()])
            .await,
        "InvalidPath",
    );
    ck(
        &c.move_entries("/src", "/src/b", &["b".into()]).await,
        "InvalidPath",
    );
    ck(
        &c.move_entries("/src", "/src/b/child", &["b".into()]).await,
        "InvalidPath",
    );
    // Still validates duplicate names on same-dir no-op
    ck(
        &c.move_entries("/src", "/src", &["b".into(), "b".into()])
            .await,
        "InvalidPath",
    );

    srv.st().reqs.clear();
    assert_eq!(
        c.move_entries("/src", "/dst", &[]).await.unwrap(),
        MoveOutcome::Immediate
    );
    assert_eq!(
        c.move_entries("/src", "/src/", &["b".into()])
            .await
            .unwrap(),
        MoveOutcome::Immediate
    );
    c.rename("/dst/a-new", "a-new").await.unwrap();
    assert!(srv.st().reqs.is_empty());

    // 5. Ambiguous "object not found" stays Error::Api (not Error::NotFound)
    for r in [
        c.mkdir("/missing/dir").await.map(|_| ()),
        c.move_entries("/missing", "/dst", &["x".into()])
            .await
            .map(|_| ()),
        c.rename("/missing/x", "y").await,
    ] {
        assert!(
            matches!(r, Err(Error::Api { code: 500, .. })),
            "expected Error::Api, got {r:?}"
        );
    }
}

#[tokio::test]
async fn mkdir_move_rename_safety_auth_and_pacing() {
    let srv = start().await;
    srv.put("/", vec![ent("src", true, 0), ent("dst", true, 0)]);
    srv.put("/src", vec![ent("a", false, 1), ent("b", false, 2)]);
    srv.put("/dst", vec![]);
    let c = srv.cli(pw(), |_| {});

    // No retry after send on HTTP 502 or API 500
    srv.r1("mkdir", "/dst/m", Reply::st(502, "gw"));
    srv.r1("move", "/src", Reply::env(500, "boom", Value::Null));
    srv.r1("rename", "/src/a", Reply::st(502, "gw"));
    ck(&c.mkdir("/dst/m").await, "Http");
    ck(&c.move_entries("/src", "/dst", &["a".into()]).await, "Api");
    ck(&c.rename("/src/a", "a2").await, "Http");
    assert_eq!(
        (
            srv.hits("mkdir", "/dst/m"),
            srv.hits("move", "/src"),
            srv.hits("rename", "/src/a")
        ),
        (1, 1, 1)
    );

    // No retry on raw TCP drop
    let (ru, rh) = raw_tcp(vec![vec![(Duration::ZERO, vec![])]]).await;
    let rc = Client::new(Config::with_token(u(&ru), "tok")).unwrap();
    ck(&rc.mkdir("/dst/m").await, "Transport");
    ck(
        &rc.move_entries("/src", "/dst", &["a".into()]).await,
        "Transport",
    );
    ck(&rc.rename("/src/a", "a2").await, "Transport");
    assert_eq!(rh.load(Ordering::SeqCst), 3);

    // Re-login once on expired envelope 401 with password auth
    srv.st().tokens.clear();
    c.mkdir("/dst/m1").await.unwrap();
    srv.st().tokens.clear();
    c.move_entries("/src", "/dst", &["a".into()]).await.unwrap();
    srv.st().tokens.clear();
    c.rename("/src/b", "b2").await.unwrap();
    assert_eq!(srv.st().issued, 4);

    // Fixed token / anonymous rejected with Error::Login without logging in
    for auth in [Auth::Token("bad".into()), Auth::Anonymous] {
        let bc = srv.cli(auth, |_| {});
        ck(&bc.mkdir("/dst/m2").await, "Login");
        ck(
            &bc.move_entries("/src", "/dst", &["b2".into()]).await,
            "Login",
        );
        ck(&bc.rename("/src/b2", "b3").await, "Login");
    }
    assert_eq!(srv.st().issued, 4);

    // Shared mutate_rate pacing & 770004 throttling
    srv.st().replies.clear();
    srv.st().tokens.push("tok".into());
    let mc = srv.tok(|g| g.mutate_rate = 20.0);
    let t0 = Instant::now();
    mc.mkdir("/dst/p1").await.unwrap();
    mc.rename("/src/b2", "b3").await.unwrap();
    mc.move_entries("/src", "/dst", &["b3".into()])
        .await
        .unwrap();
    assert!(t0.elapsed() >= ms(80));
    srv.r1(
        "mkdir",
        "/dst/th",
        Reply::env(500, "770004 访问上限", Value::Null),
    );
    ck(&mc.mkdir("/dst/th").await, "Api");
    assert_eq!(mc.limits().mutate_rate, 10.0);
}

#[tokio::test]
async fn mkdir_move_rename_invalidation_oracle() {
    let srv = start().await;

    // 1. mkdir invalidates target + all ancestors up to "/", preserves siblings
    for mode in 0..3 {
        srv.reset();
        srv.put("/", vec![ent("a", true, 0), ent("sib", true, 0)]);
        srv.put("/a", vec![ent("b", true, 0)]);
        srv.put("/a/b", vec![]);
        srv.put("/sib", vec![ent("f", false, 1)]);
        let c = srv.tok(|_| {});
        for d in ["/", "/a", "/a/b", "/sib"] {
            c.list(d).await.unwrap();
        }
        c.link("/sib/f").await.unwrap();
        if mode == 2 {
            let (a, r) = gate();
            srv.r1("mkdir", "/a/b/c", Reply::gate(&a, &r, None));
            let t = tokio::spawn({
                let c = c.clone();
                async move { c.mkdir("/a/b/c").await }
            });
            a.notified().await;
            t.abort();
            let _ = t.await;
        } else {
            if mode == 1 {
                srv.r1("mkdir", "/a/b/c", Reply::st(502, "f"));
            }
            assert_eq!(c.mkdir("/a/b/c").await.is_ok(), mode == 0);
        }
        for d in ["/", "/a", "/a/b", "/sib"] {
            let _ = c.list(d).await;
        }
        let _ = c.link("/sib/f").await;
        assert_eq!(
            (
                srv.hits("list", "/"),
                srv.hits("list", "/a"),
                srv.hits("list", "/a/b"),
                srv.hits("list", "/sib"),
                srv.hits("link", "/sib/f")
            ),
            (2, 2, 2, 1, 1)
        );
    }

    // 2. move_entries invalidates src_dir, dst_dir, moved subtrees & dst collision subtrees
    for mode in 0..3 {
        srv.reset();
        srv.put(
            "/",
            vec![
                ent("src", true, 0),
                ent("dst", true, 0),
                ent("keep", true, 0),
            ],
        );
        srv.put("/src", vec![ent("dir", true, 0), ent("stay", false, 1)]);
        srv.put("/src/dir", vec![ent("f", false, 1)]);
        srv.put("/dst", vec![ent("dir", true, 0), ent("other", false, 1)]);
        srv.put("/dst/dir", vec![ent("g", false, 1)]);
        srv.put("/keep", vec![ent("k", false, 1)]);
        let c = srv.tok(|_| {});
        for d in ["/src", "/src/dir", "/dst", "/dst/dir", "/keep"] {
            c.list(d).await.unwrap();
        }
        for f in [
            "/src/dir/f",
            "/src/stay",
            "/dst/dir/g",
            "/dst/other",
            "/keep/k",
        ] {
            c.link(f).await.unwrap();
        }
        if mode == 2 {
            let (a, r) = gate();
            srv.r1("move", "/src", Reply::gate(&a, &r, None));
            let t = tokio::spawn({
                let c = c.clone();
                async move { c.move_entries("/src", "/dst", &["dir".into()]).await }
            });
            a.notified().await;
            t.abort();
            let _ = t.await;
        } else {
            if mode == 1 {
                srv.r1("move", "/src", Reply::st(502, "f"));
            }
            assert_eq!(
                c.move_entries("/src", "/dst", &["dir".into()])
                    .await
                    .is_ok(),
                mode == 0
            );
        }
        for d in ["/src", "/src/dir", "/dst", "/dst/dir", "/keep"] {
            let _ = c.list(d).await;
        }
        for f in [
            "/src/dir/f",
            "/src/stay",
            "/dst/dir/g",
            "/dst/other",
            "/keep/k",
        ] {
            let _ = c.link(f).await;
        }
        assert_eq!(
            (
                srv.hits("list", "/src"),
                srv.hits("list", "/src/dir"),
                srv.hits("list", "/dst"),
                srv.hits("list", "/dst/dir"),
                srv.hits("list", "/keep"),
            ),
            (2, 2, 2, 2, 1)
        );
        assert_eq!(
            (
                srv.hits("link", "/src/dir/f"),
                srv.hits("link", "/dst/dir/g"),
                srv.hits("link", "/src/stay"),
                srv.hits("link", "/dst/other"),
                srv.hits("link", "/keep/k"),
            ),
            (2, 2, 1, 1, 1)
        );
    }

    // 3. rename invalidates parent dir, old subtree/link, and new subtree/link
    for mode in 0..3 {
        srv.reset();
        srv.put(
            "/w",
            vec![
                ent("old", true, 0),
                ent("new", true, 0),
                ent("sib", false, 1),
            ],
        );
        srv.put("/w/old", vec![ent("a", false, 1)]);
        srv.put("/w/new", vec![ent("b", false, 1)]);
        let c = srv.tok(|_| {});
        for d in ["/w", "/w/old", "/w/new"] {
            c.list(d).await.unwrap();
        }
        for f in ["/w/old/a", "/w/new/b", "/w/sib"] {
            c.link(f).await.unwrap();
        }
        if mode == 2 {
            let (a, r) = gate();
            srv.r1("rename", "/w/old", Reply::gate(&a, &r, None));
            let t = tokio::spawn({
                let c = c.clone();
                async move { c.rename("/w/old", "new").await }
            });
            a.notified().await;
            t.abort();
            let _ = t.await;
        } else {
            if mode == 1 {
                srv.r1("rename", "/w/old", Reply::st(502, "f"));
            }
            assert_eq!(c.rename("/w/old", "new").await.is_ok(), mode == 0);
        }
        for d in ["/w", "/w/old", "/w/new"] {
            let _ = c.list(d).await;
        }
        for f in ["/w/old/a", "/w/new/b", "/w/sib"] {
            let _ = c.link(f).await;
        }
        assert_eq!(
            (
                srv.hits("list", "/w"),
                srv.hits("list", "/w/old"),
                srv.hits("list", "/w/new"),
                srv.hits("link", "/w/old/a"),
                srv.hits("link", "/w/new/b"),
                srv.hits("link", "/w/sib"),
            ),
            (2, 2, 2, 2, 2, 1)
        );
    }
}
