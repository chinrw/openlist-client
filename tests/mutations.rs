//! Black-box tests for `put_bytes` and `remove`: header encoding, single-attempt
//! safety, auth matrix, shared mutate pacing, and exact cache invalidation.

mod common;

use std::{sync::{Arc, atomic::Ordering}, time::{Duration, Instant}};

use bytes::Bytes;
use common::{Reply, Rng, dir, file, raw_tcp_server, start};
use openlist_client::{Client, Config, Error, path};
use serde_json::json;
use tokio::sync::Notify;

// I-05, I-37, BUG-19
#[tokio::test]
async fn put_header_encoding_and_binary_fuzz() {
    let srv = start().await;
    srv.fake.accept_token("tok");
    let c = srv.tok_client("tok");
    let mut rng = Rng::new();
    let seed = rng.seed();
    let paths = ["/dir/海报 1+%23.jpg", "dir//sub/%2e%2e/a b#c+d", "/dir/line\r\nbreak.bin", "/root_file.bin", "/a/...", "/a/.hidden"];
    for (case, raw) in paths.iter().enumerate() {
        let payload: Vec<u8> = (0..if case == 0 { 0 } else { 1 + rng.usize(4096) }).map(|_| rng.next_u64() as u8).collect();
        srv.fake.clear_reqs();
        if case == 1 {
            srv.fake.reply("put", &path::normalize(raw).unwrap(), Reply::ok_data(json!({"task": {"id": "t1"}})));
        }
        c.put_bytes(raw, Bytes::from(payload.clone())).await.unwrap();
        let req = srv.fake.reqs().pop().unwrap();
        let fp = req.headers["file-path"].to_str().unwrap();
        assert!(fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'%'), "seed={seed} case={case} fp={fp:?}");
        assert_eq!(percent_encoding::percent_decode_str(fp).decode_utf8().unwrap(), path::normalize(raw).unwrap());
        assert_eq!(req.body, payload, "seed={seed} case={case}");
    }
}

// I-02, I-21, I-32, I-33, I-37, BUG-15, BUG-19
#[tokio::test]
async fn mutation_input_guard_no_retry_auth_and_shared_pacing() {
    let srv = start().await;
    srv.fake.put("/w", vec![file("a", 1), file("b", 2)]);
    let c = srv.client();

    for bad in ["/", "/a/../b", "/a\\b", "/a/\0b"] {
        assert!(matches!(c.put_bytes(bad, Bytes::new()).await, Err(Error::InvalidPath { .. })));
    }
    for bad in ["", ".", "..", "x/y", "a\\b", "a\0b"] {
        assert!(matches!(c.remove("/w", &["a".into(), bad.into()]).await, Err(Error::InvalidPath { .. })));
    }
    c.remove("/w", &[]).await.unwrap();
    assert_eq!(srv.fake.reqs().len(), 0);

    // BUG-19: non-401 failures send AT MOST ONCE (HTTP 502, API 500, dropped TCP reply)
    srv.fake.reply("put", "/w/fail", Reply::status(502, "gw"));
    assert!(matches!(c.put_bytes("/w/fail", Bytes::from_static(b"x")).await, Err(Error::Http { status: 502, .. })));
    assert_eq!(srv.fake.hits("put", "/w/fail"), 1);
    srv.fake.reply("remove", "/w", Reply::code(500, "err"));
    assert!(matches!(c.remove("/w", &["a".into()]).await, Err(Error::Api { code: 500, .. })));
    assert_eq!(srv.fake.hits("remove", "/w"), 1);

    let (raw_url, raw_hits, handle) = raw_tcp_server(vec![vec![(Duration::ZERO, vec![])]]).await;
    let raw_c = Client::new(Config::with_token(raw_url.parse().unwrap(), "tok")).unwrap();
    assert!(matches!(raw_c.put_bytes("/w/lost", Bytes::from_static(b"123")).await, Err(Error::Transport { .. })));
    assert_eq!(raw_hits.load(Ordering::SeqCst), 1);
    assert!(matches!(raw_c.remove("/w", &["a".into()]).await, Err(Error::Transport { .. })));
    assert_eq!(raw_hits.load(Ordering::SeqCst), 2);
    handle.abort();

    // BUG-19: 401 auth matrix across Password, Token, and Anonymous
    assert_eq!(srv.fake.logins(), 1);
    srv.fake.expire_tokens();
    c.put_bytes("/w/re", Bytes::from_static(b"1")).await.unwrap();
    assert_eq!((srv.fake.logins(), srv.fake.hits("put", "/w/re")), (2, 2));
    srv.fake.expire_tokens();
    c.remove("/w", &["a".into()]).await.unwrap();
    assert_eq!(srv.fake.logins(), 3);
    srv.fake.reply_n("put", "/w/p401", 2, Reply::code(401, "still bad"));
    assert!(matches!(c.put_bytes("/w/p401", Bytes::from_static(b"1")).await, Err(Error::Api { code: 401, .. })));
    assert_eq!((srv.fake.logins(), srv.fake.hits("put", "/w/p401")), (4, 2));
    for bad_c in [srv.tok_client("revoked"), Client::new(srv.guest_config()).unwrap()] {
        assert!(matches!(bad_c.put_bytes("/w/no", Bytes::from_static(b"1")).await, Err(Error::Login { code: 401, .. })));
        assert!(matches!(bad_c.remove("/w", &["b".into()]).await, Err(Error::Login { code: 401, .. })));
    }
    assert_eq!(srv.fake.logins(), 4);

    // BUG-15: over-budget 429/503 -> RateLimited in 1 hit
    for st in [429u16, 503] {
        let mut ocfg = srv.config(); ocfg.cooldown_budget = Duration::from_millis(50);
        srv.fake.reply("put", "/w/rl", Reply::status_hdr(st, "Retry-After", "301", "slow"));
        assert!(matches!(Client::new(ocfg.clone()).unwrap().put_bytes("/w/rl", Bytes::from_static(b"1")).await, Err(Error::RateLimited)));
        srv.fake.reply("remove", "/w", Reply::status_hdr(st, "Retry-After", "301", "slow"));
        assert!(matches!(Client::new(ocfg).unwrap().remove("/w", &["b".into()]).await, Err(Error::RateLimited)));
    }

    // Shared mutate_rate pacing & throttle isolation
    srv.fake.accept_token("tok");
    let mut mcfg = srv.token_config("tok");
    mcfg.mutate_rate = 20.0; mcfg.link_rate = 1000.0;
    let mc = Client::new(mcfg).unwrap();
    let t0 = Instant::now();
    mc.put_bytes("/w/m1", Bytes::from_static(b"1")).await.unwrap();
    mc.remove("/w", &["b".into()]).await.unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(40), "shared mutate_rate: {:?}", t0.elapsed());
    srv.fake.reply("put", "/w/b502", Reply::status(502, "gw"));
    assert!(mc.put_bytes("/w/b502", Bytes::from_static(b"1")).await.is_err());
    assert_eq!(mc.limits().mutate_rate, 20.0);
    srv.fake.reply("put", "/w/th", Reply::code(500, "770004 访问上限"));
    assert!(mc.put_bytes("/w/th", Bytes::from_static(b"1")).await.is_err());
    assert_eq!((mc.limits().mutate_rate, mc.limits().link_rate), (10.0, 1000.0));
}

// I-17, I-37, BUG-11, BUG-26
#[tokio::test]
async fn mutation_cache_invalidation_precision_and_cancel_oracle() {
    let srv = start().await;
    for (dir_path, pfx) in [("/w", "/w"), ("/", "")] {
        for mode in 0..6 {
            srv.fake.reset();
            srv.fake.accept_token("tok");
            srv.fake.put("/", vec![dir("w"), dir("sub"), dir("sub2"), file("a", 1), file("a2", 2)]);
            srv.fake.put("/sub", vec![file("c", 1)]);
            srv.fake.put("/sub2", vec![file("c", 2)]);
            srv.fake.put("/w", vec![dir("sub"), dir("sub2"), file("a", 1), file("a2", 2)]);
            srv.fake.put("/w/sub", vec![file("c", 1)]);
            srv.fake.put("/w/sub2", vec![file("c", 2)]);
            let c = srv.tok_client("tok");

            let (tf, sf, td, tc, sd, sc) = (
                format!("{pfx}/a"), format!("{pfx}/a2"), format!("{pfx}/sub"),
                format!("{pfx}/sub/c"), format!("{pfx}/sub2"), format!("{pfx}/sub2/c"),
            );
            for d in [dir_path, &td, &sd] { c.list(d).await.unwrap(); }
            for f in [&tf, &sf, &tc, &sc] { c.link(f).await.unwrap(); }

            let is_put = mode < 3;
            match mode {
                0 => c.put_bytes(&tf, Bytes::from_static(b"ok")).await.unwrap(),
                1 => { srv.fake.reply("put", &tf, Reply::status(502, "f")); assert!(c.put_bytes(&tf, Bytes::from_static(b"f")).await.is_err()); }
                2 => {
                    // BUG-11: cancelled put still invalidates cache
                    let (a, r) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
                    srv.fake.reply("put", &tf, Reply::gate(&a, &r, Reply::Pass));
                    let t = tokio::spawn({ let c = c.clone(); let p = tf.clone(); async move { c.put_bytes(&p, Bytes::from_static(b"c")).await } });
                    a.notified().await; t.abort(); let _ = t.await;
                }
                3 => c.remove(dir_path, &["sub".into()]).await.unwrap(),
                4 => { srv.fake.reply("remove", dir_path, Reply::status(502, "f")); assert!(c.remove(dir_path, &["sub".into()]).await.is_err()); }
                _ => {
                    // BUG-11: cancelled remove still invalidates cache
                    let (a, r) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
                    srv.fake.reply("remove", dir_path, Reply::gate(&a, &r, Reply::Pass));
                    let t = tokio::spawn({ let c = c.clone(); let d = dir_path.to_owned(); async move { c.remove(&d, &["sub".into()]).await } });
                    a.notified().await; t.abort(); let _ = t.await;
                }
            }
            c.list(dir_path).await.unwrap();
            assert_eq!(srv.fake.hits("list", dir_path), 2, "dir={dir_path} mode={mode}");
            // BUG-26: prefix-sharing siblings (/a2, /sub2, /sub2/c) stay cached
            c.list(&sd).await.unwrap(); c.link(&sf).await.unwrap(); c.link(&sc).await.unwrap();
            assert_eq!((srv.fake.hits("list", &sd), srv.fake.hits("link", &sf), srv.fake.hits("link", &sc)), (1, 1, 1));
            if is_put {
                c.link(&tf).await.unwrap();
                assert_eq!(srv.fake.hits("link", &tf), 2);
            } else {
                let _ = c.list(&td).await; let _ = c.link(&tc).await;
                assert_eq!((srv.fake.hits("list", &td), srv.fake.hits("link", &tc)), (2, 2));
            }
        }
    }
}
