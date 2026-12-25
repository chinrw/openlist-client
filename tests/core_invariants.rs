//! Black-box property tests: path algebra, config matrix, error classification,
//! secret redaction, listing digests, and INV-23/24/27 counterexamples.

mod common;

use std::{collections::BTreeMap, time::{Duration, Instant, SystemTime}};

use common::Rng;
use openlist_client::{Auth, Client, Config, Entry, Error, ErrorKind, FileInfo, Link, Listing, ListingDigest, path};
use reqwest::header::{HeaderMap, HeaderValue};
use tokio::sync::Semaphore;

fn is_canonical(p: &str) -> bool {
    p == "/" || (p.starts_with('/') && !p.ends_with('/') && p[1..].split('/').all(|s| !s.is_empty() && s != "." && s != ".." && !s.contains(['\\', '\0'])))
}

// I-01, I-02, I-03, BUG-07
#[test]
fn path_normalization_and_join_split_algebra() {
    let mut rng = Rng::new();
    let seed = rng.seed();
    let parts = ["", "/", "//", ".", "..", "...", ".hidden", "a.", "..b", "a\\b", "a\0b", "%2e%2e", "MixedCase", "海报 1+#", "sub", "file.mp3"];
    for case in 0..300 {
        let len = 1 + rng.usize(5);
        let raw = (0..len).map(|_| *rng.pick(&parts)).collect::<Vec<_>>().join(if rng.bool() { "/" } else { "" });
        let expect_bad = raw.split('/').filter(|s| !s.is_empty()).any(|s| s == "." || s == ".." || s.contains(['\\', '\0']));
        match path::normalize(&raw) {
            Ok(norm) => {
                assert!(!expect_bad && is_canonical(&norm), "seed={seed} case={case} raw={raw:?} norm={norm:?}");
                assert_eq!(path::normalize(&norm).unwrap(), norm, "seed={seed}");
                let rp: Vec<_> = raw.split('/').filter(|s| !s.is_empty()).collect();
                let np: Vec<_> = norm.split('/').filter(|s| !s.is_empty()).collect();
                assert_eq!(rp, np, "seed={seed} raw={raw:?}");
            }
            Err(Error::InvalidPath { .. }) => assert!(expect_bad, "seed={seed} case={case} raw={raw:?}"),
            Err(other) => panic!("seed={seed} case={case} unexpected {other:?}"),
        }
    }
    for p in ["/", "", "noslash", "/a/", "/a/b/"] { assert_eq!(path::split(p), None); }
    let segs = ["a", "...", ".dot", "a.", "..b", "%2e%2e", "Mixed", "海报"];
    for case in 0..150 {
        let mut dir = String::from("/");
        for _ in 0..rng.usize(4) { dir = path::join(&dir, rng.pick(&segs)).unwrap(); }
        let name = *rng.pick(&segs);
        let joined = path::join(&dir, name).unwrap();
        assert!(is_canonical(&joined) && path::split(&joined) == Some((dir.as_str(), name)), "seed={seed} case={case}");
        assert_eq!(path::join(&format!("//{dir}//"), name).unwrap(), joined);
    }
    for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        assert!(matches!(path::join("/ok", bad), Err(Error::InvalidPath { .. })));
    }
    assert!(matches!(path::join("/a/../b", "ok"), Err(Error::InvalidPath { .. })));
}

// I-06, BUG-17, BUG-31
#[test]
fn config_validation_matrix() {
    let base = || Config::new("http://openlist.test".parse().unwrap(), "user", "secret");
    assert!(Client::new(base()).is_ok());
    assert!(Client::new(Config::anonymous("https://openlist.test/sub".parse().unwrap())).is_ok());
    assert!(Client::new(Config::with_token("http://openlist.test".parse().unwrap(), "tok")).is_ok());

    let (mut inf, mut min_ok) = (base(), base());
    inf.link_rate = f64::INFINITY; inf.mutate_rate = f64::INFINITY;
    let c = Client::new(inf).unwrap();
    assert_eq!((c.config().link_rate, c.limits().link_rate, c.limits().mutate_rate), (f64::INFINITY, f64::INFINITY, f64::INFINITY));
    min_ok.link_rate = 0.001; min_ok.mutate_rate = 0.001;
    assert!(Client::new(min_ok).is_ok());

    for u in ["ftp://openlist.test", "file:///etc/passwd", "mailto:a@b", "http://admin:hunter2@openlist.test", "http://user@openlist.test"] {
        let mut cfg = base(); cfg.url = u.parse().unwrap();
        assert!(Client::new(cfg).is_err(), "url={u}");
    }
    for r in [0.0, -1.0, 0.0009, 1e-20, f64::NAN, f64::NEG_INFINITY] {
        let (mut c1, mut c2) = (base(), base()); c1.link_rate = r; c2.mutate_rate = r;
        assert!(Client::new(c1).is_err() && Client::new(c2).is_err(), "rate={r}");
    }
    for t in ["", "tok\n", "tok\r", "tok\0", "tok\x7f"] {
        assert!(Client::new(Config::with_token("http://openlist.test".parse().unwrap(), t)).is_err());
    }
    let bads: [fn(&mut Config); 8] = [
        |c| c.auth = Auth::Password { username: String::new(), password: "p".into() },
        |c| c.user_agent = "bad\r\nX: 1".into(),
        |c| c.list_concurrency = 0,
        |c| c.max_api_requests = 0,
        |c| c.max_transfers = 0,
        |c| c.listing_cache_capacity = 0,
        |c| c.link_cache_capacity = 0,
        |c| c.max_pending_links = 0,
    ];
    for (i, f) in bads.iter().enumerate() {
        let mut cfg = base(); f(&mut cfg);
        assert!(Client::new(cfg).is_err(), "bad[{i}]");
    }
}

// INV-27: Client::new must reject semaphore permit overflows without panicking
#[test]
fn inv27_config_rejects_semaphore_overflow_without_panic() {
    for permits in [Semaphore::MAX_PERMITS + 1, usize::MAX] {
        let (mut c1, mut c2) = (
            Config::anonymous("http://openlist.test".parse().unwrap()),
            Config::anonymous("http://openlist.test".parse().unwrap()),
        );
        c1.max_api_requests = permits; c2.max_transfers = permits;
        assert!(Client::new(c1).is_err() && Client::new(c2).is_err(), "permits={permits}");
    }
}

// I-26, BUG-14
#[test]
fn error_classification_algebra() {
    let markers = ["", "object not found", "违规内容", "770004", "访问上限", "访问频繁"];
    for code in [200i64, 301, 400, 401, 403, 404, 408, 429, 500, 501, 502, 503, 504, 505, 507, 520] {
        for m in markers {
            let (blocked, nf) = (m == "违规内容", m == "object not found");
            let api = Error::Api { code, path: "/a".into(), message: m.into() };
            assert_eq!(api.is_blocked(), blocked);
            assert_eq!(api.is_retryable(), code == 500 && !blocked && !nf);
            assert_eq!(api.kind(), if !blocked && (code == 401 || code >= 500) { ErrorKind::Unavailable } else { ErrorKind::Upstream });
            let status = code as u16;
            let http = Error::Http { status, path: "/a".into(), body: m.into() };
            assert_eq!(http.is_blocked(), blocked);
            assert_eq!(http.is_retryable(), matches!(status, 408 | 429 | 500 | 502..=504 | 506..=599) && !blocked && !nf);
            assert_ne!(http.kind(), ErrorKind::NotFound);
        }
    }
    let nf = Error::NotFound { path: "/a".into() };
    assert_eq!(nf.kind(), ErrorKind::NotFound);
    assert!(!nf.is_retryable() && !nf.is_blocked());
    for retryable in [true, false] {
        let tr = Error::Transport { path: "/a".into(), message: "io".into(), retryable };
        assert_eq!((tr.kind(), tr.is_retryable(), tr.is_blocked()), (ErrorKind::Unavailable, retryable, false));
    }
    for e in [
        Error::Login { code: 401, message: "m".into() }, Error::RateLimited, Error::Busy,
        Error::Incomplete { path: "/a".into(), got: 1, total: 2 }, Error::Protocol { path: "/a".into(), message: "m".into() },
    ] {
        assert_eq!((e.kind(), e.is_retryable(), e.is_blocked()), (ErrorKind::Unavailable, false, false));
    }
    let inv = Error::InvalidPath { path: "..".into() };
    assert_eq!((inv.kind(), inv.is_retryable(), inv.is_blocked()), (ErrorKind::Upstream, false, false));
}

// INV-23: Blocked Error::Http must report ErrorKind::Upstream
#[test]
fn inv23_blocked_http_kind_is_upstream() {
    for status in [400u16, 403, 404, 429, 500, 502, 503] {
        let e = Error::Http { status, path: "/a".into(), body: "blocked: 违规内容".into() };
        assert!(e.is_blocked() && !e.is_retryable() && e.kind() == ErrorKind::Upstream, "status={status} kind={:?}", e.kind());
    }
}

// I-07, BUG-28
#[test]
fn secret_redaction_in_debug_and_display() {
    let secrets = ["PASS_C1", "TOK_C2", "SIGN_C3", "Q_C4", "F_C5", "HDR_C6", "USER_C7", "BODY_C8"];
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("HDR_C6"));
    let link = Link { url: "https://USER_C7:PASS_C1@cdn.example:8443/p/@at/file?k=Q_C4#F_C5".parse().unwrap(), headers, expires_at: None };
    let link_dbg = format!("{link:?}");
    assert!(link_dbg.contains("https://cdn.example:8443/p/@at/file"), "{link_dbg}");
    let entry = Entry { name: "a.mp3".into(), is_dir: false, size: 1, modified: None, sign: "SIGN_C3".into(), hashes: BTreeMap::new() };
    let entry_dbg = format!("{entry:?}");
    assert!(entry_dbg.contains("signed: true"), "{entry_dbg}");
    let info = FileInfo { entry, raw_url: "https://USER_C7:PASS_C1@cdn.example/f?sig=Q_C4#F_C5".into() };
    let cfg_pw = Config::new("http://openlist.test".parse().unwrap(), "reader", "PASS_C1");
    let cfg_tok = Config::with_token("http://openlist.test".parse().unwrap(), "TOK_C2");
    let client = Client::new(cfg_pw.clone()).unwrap();
    for out in [
        link_dbg, entry_dbg, format!("{info:?}"), format!("{cfg_pw:?}"), format!("{cfg_tok:?}"), format!("{client:?}"),
        Error::Api { code: 500, path: "/a".into(), message: "BODY_C8".into() }.to_string(),
        Error::Http { status: 500, path: "/a".into(), body: "BODY_C8".into() }.to_string(),
        Error::Login { code: 401, message: "TOK_C2".into() }.to_string(),
    ] {
        for s in secrets { assert!(!out.contains(s), "leaked {s} in {out}"); }
    }
}

// INV-24 (part 1): Config::Debug must redact userinfo/query/fragment in config.url
#[test]
fn inv24_config_debug_redacts_url_userinfo() {
    let url = "http://admin:HUNTER2_CANARY@openlist.test/p?k=Q_CANARY#F_CANARY".parse().unwrap();
    let dbg = format!("{:?}", Config::new(url, "reader", "PASS_CANARY"));
    for s in ["HUNTER2_CANARY", "PASS_CANARY", "Q_CANARY", "F_CANARY"] {
        assert!(!dbg.contains(s), "Config::Debug leaked {s} in {dbg}");
    }
}

// I-08, I-09, BUG-34
#[test]
fn listing_digest_multiset_algebra_and_hex_safety() {
    let mut rng = Rng::new();
    let seed = rng.seed();
    let mk = |name: &str, is_dir: bool, size: u64, modified: Option<SystemTime>| Entry {
        name: name.into(), is_dir, size, modified, sign: String::new(), hashes: BTreeMap::new(),
    };
    let wrap = |entries, path: &str, provider: &str| Listing { path: path.into(), entries, provider: provider.into(), fetched_at: Instant::now() };
    for case in 0..40 {
        let mut entries: Vec<Entry> = (0..1 + rng.usize(12)).map(|_| {
            let m = match rng.usize(4) {
                0 => None,
                1 => Some(SystemTime::UNIX_EPOCH),
                2 => Some(SystemTime::UNIX_EPOCH + Duration::new(rng.next_u64() % 1_000_000, rng.usize(1_000_000_000) as u32)),
                _ => Some(SystemTime::UNIX_EPOCH - Duration::new(1 + (rng.next_u64() % 1000), 7)),
            };
            mk(&format!("f{}", rng.usize(5)), rng.bool(), rng.next_u64() % 1000, m)
        }).collect();
        let d0 = wrap(entries.clone(), "/a", "P1").digest();
        let hex = d0.to_string();
        assert_eq!(ListingDigest::from_bytes(*d0.as_bytes()), d0);
        assert!(hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(ListingDigest::from_hex(&hex), Some(d0));
        assert_eq!(ListingDigest::from_hex(&hex.to_ascii_uppercase()), Some(d0));

        let mut perm = entries.clone();
        rng.shuffle(&mut perm);
        for e in &mut perm { e.sign = format!("s{}", rng.next_u64()); e.hashes.insert("md5".into(), "x".into()); }
        assert_eq!(wrap(perm, "/other", "P2").digest(), d0, "seed={seed} case={case}");
        let mut dup = entries.clone(); dup.push(entries[0].clone());
        assert_ne!(wrap(dup, "/a", "P1").digest(), d0, "seed={seed} case={case}");
        entries[0].size = entries[0].size.wrapping_add(1);
        assert_ne!(wrap(entries, "/a", "P1").digest(), d0, "seed={seed} case={case}");
    }
    let d_none = wrap(vec![mk("a", false, 1, None)], "/d", "p").digest();
    let d_ep = wrap(vec![mk("a", false, 1, Some(SystemTime::UNIX_EPOCH))], "/d", "p").digest();
    let d_p1 = wrap(vec![mk("a", false, 1, Some(SystemTime::UNIX_EPOCH + Duration::from_nanos(1)))], "/d", "p").digest();
    let d_m1 = wrap(vec![mk("a", false, 1, Some(SystemTime::UNIX_EPOCH - Duration::from_nanos(1)))], "/d", "p").digest();
    let d_dir = wrap(vec![mk("a", true, 1, None)], "/d", "p").digest();
    for (a, b) in [(d_none, d_ep), (d_ep, d_p1), (d_ep, d_m1), (d_p1, d_m1), (d_none, d_dir)] { assert_ne!(a, b); }
    assert_ne!(
        wrap(vec![mk("ab", false, 0, None), mk("c", false, 0, None)], "/d", "p").digest(),
        wrap(vec![mk("a", false, 0, None), mk("bc", false, 0, None)], "/d", "p").digest(),
    );
    for bad in [String::new(), "a".repeat(63), "a".repeat(65), "g".repeat(64), format!("+{}", "0".repeat(63)), "é".repeat(32), format!("{}é", "a".repeat(62))] {
        assert_eq!(ListingDigest::from_hex(&bad), None, "bad={bad:?}");
    }
}
