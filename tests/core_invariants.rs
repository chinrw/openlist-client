//! Black-box property tests: path, config, error algebra, redaction, digests,
//! and INV-23/24/27.

mod common;

use std::time::{Duration, Instant, SystemTime as ST};

use common::Rng;
use openlist_client::ErrorKind::{NotFound, Unavailable, Upstream};
use openlist_client::{Client, Config, Entry, Error, FileInfo, Link, Listing, ListingDigest, path};
use reqwest::header::{HeaderMap, HeaderValue};
use tokio::sync::Semaphore;

fn e(n: &str, is_dir: bool, size: u64, modified: Option<ST>) -> Entry {
    let (name, sign, hashes) = (n.into(), String::new(), Default::default());
    Entry {
        name,
        is_dir,
        size,
        modified,
        sign,
        hashes,
    }
}
fn w(entries: Vec<Entry>, p: &str) -> Listing {
    let (path, provider, fetched_at) = (p.into(), "P".into(), Instant::now());
    Listing {
        path,
        entries,
        provider,
        fetched_at,
    }
}
fn ol() -> url::Url {
    "http://ol.test".parse().unwrap()
}
#[test]
fn path_and_config_invariants() {
    let mut r = Rng::new();
    let ts = [
        "", "/", "//", ".", "..", "...", ".a", "a.", "..b", "a\\b", "a\0b", "海报",
    ];
    for _ in 0..300 {
        let raw: Vec<_> = (0..1 + r.usize(5)).map(|_| ts[r.usize(12)]).collect();
        let raw = raw.join(["/", ""][r.usize(2)]);
        let bad = raw
            .split('/')
            .any(|s| matches!(s, "." | "..") || s.contains(['\\', '\0']));
        if let Ok(n) = path::normalize(&raw) {
            let eq = raw
                .split('/')
                .filter(|x| !x.is_empty())
                .eq(n.split('/').filter(|x| !x.is_empty()));
            assert!(!bad && (n == "/" || (n.starts_with('/') && !n.ends_with('/'))) && eq);
            assert_eq!(path::normalize(&n).unwrap(), n);
        } else {
            assert!(bad, "{raw:?}");
        }
    }
    assert!(
        ["/", "", "x", "/a/", "/a/b/"]
            .iter()
            .all(|p| path::split(p).is_none())
    );
    let segs = ["a", "...", ".d", "a.", "..b", "%2e%2e", "Mix", "海报"];
    for _ in 0..150 {
        let mut d = "/".to_owned();
        (0..r.usize(4)).for_each(|_| d = path::join(&d, segs[r.usize(8)]).unwrap());
        let n = segs[r.usize(8)];
        let j = path::join(&d, n).unwrap();
        assert!(
            path::split(&j) == Some((&d, n)) && path::join(&format!("//{d}//"), n).unwrap() == j
        );
    }
    assert!(
        ["", ".", "..", "a/b", "a\\b", "a\0b"]
            .iter()
            .all(|n| path::join("/ok", n).is_err())
    );
    assert!(path::join("/a/../b", "ok").is_err());
    let base = || Config::new(ol(), "u", "p");
    let anon = |u: &str| Client::new(Config::anonymous(u.parse().unwrap())).is_ok();
    let tok = |t: &str| Client::new(Config::with_token(ol(), t)).is_ok();
    let (mut inf, mut min) = (base(), base());
    (inf.link_rate, inf.mutate_rate) = (f64::INFINITY, f64::INFINITY);
    (min.link_rate, min.mutate_rate) = (0.001, 0.001);
    let l = Client::new(inf).unwrap().limits();
    assert!(l.link_rate.is_infinite() && l.mutate_rate.is_infinite());
    assert!(Client::new(min).is_ok() && anon("https://ol.test/sub") && tok("tok"));
    assert!(
        !anon("ftp://ol.test")
            && !anon("file:///a")
            && !anon("http://u:p@ol.test")
            && !anon("http://u@ol.test")
    );
    for rate in [0.0, -1.0, 0.0009, 1e-20, f64::NAN, f64::NEG_INFINITY] {
        let (mut a, mut b) = (base(), base());
        (a.link_rate, b.mutate_rate) = (rate, rate);
        assert!(Client::new(a).is_err() && Client::new(b).is_err());
    }
    assert!(["", "t\n", "t\r", "t\0", "t\x7f"].iter().all(|t| !tok(t)));
    assert!(Client::new(Config::new(ol(), "", "p")).is_err());
    let bad = |f: fn(&mut Config)| {
        let mut x = base();
        f(&mut x);
        assert!(Client::new(x).is_err());
    };
    bad(|c| c.user_agent = "a\r\nX: 1".into());
    bad(|c| c.list_concurrency = 0);
    bad(|c| c.max_api_requests = 0);
    bad(|c| c.max_transfers = 0);
    bad(|c| c.listing_cache_capacity = 0);
    bad(|c| c.link_cache_capacity = 0);
    bad(|c| c.max_pending_links = 0);
    bad(|c| c.max_api_requests = Semaphore::MAX_PERMITS + 1);
    bad(|c| c.max_transfers = Semaphore::MAX_PERMITS + 1);
}
#[test]
fn error_algebra_and_redaction() {
    let ck =
        |e: &Error, k, r, b| assert_eq!((e.kind(), e.is_retryable(), e.is_blocked()), (k, r, b));
    let (mut api, mut http) = (
        Error::Api {
            code: 0,
            path: "/a".into(),
            message: "".into(),
        },
        Error::Http {
            status: 0,
            path: "/a".into(),
            body: "".into(),
        },
    );
    for c in [
        200, 301, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504, 507, 520,
    ] {
        for s in [
            "",
            "object not found",
            "违规内容",
            "770004",
            "访问上限",
            "访问频繁",
        ] {
            let (blk, nf, st) = (s == "违规内容", s == "object not found", c as u16);
            if let Error::Api { code, message, .. } = &mut api {
                (*code, *message) = (c, s.into());
            }
            if let Error::Http { status, body, .. } = &mut http {
                (*status, *body) = (st, s.into());
            }
            let ak = if !blk && (c == 401 || c >= 500) {
                Unavailable
            } else {
                Upstream
            };
            let ret = matches!(st, 408 | 429 | 500 | 502..=504 | 506..=599) && !blk && !nf;
            ck(&api, ak, c == 500 && !blk && !nf, blk);
            ck(&http, if blk { Upstream } else { Unavailable }, ret, blk);
        }
    }
    let (p, m) = ("/a".to_owned(), "m".to_owned());
    let tt = Error::Transport {
        path: p.clone(),
        message: m.clone(),
        retryable: true,
    };
    let tf = Error::Transport {
        path: p.clone(),
        message: m.clone(),
        retryable: false,
    };
    let ic = Error::Incomplete {
        path: p.clone(),
        got: 1,
        total: 2,
    };
    let pr = Error::Protocol {
        path: p.clone(),
        message: m.clone(),
    };
    let lg = Error::Login {
        code: 401,
        message: m,
    };
    ck(&Error::NotFound { path: p }, NotFound, false, false);
    ck(
        &Error::InvalidPath { path: "..".into() },
        Upstream,
        false,
        false,
    );
    ck(&tt, Unavailable, true, false);
    for x in [&tf, &lg, &Error::RateLimited, &Error::Busy, &ic, &pr] {
        ck(x, Unavailable, false, false);
    }
    let sec = ["P_1", "T_2", "S_3", "Q_4", "F_5", "H_6", "U_7", "B_8"];
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("H_6"));
    let url = "https://U_7:P_1@cdn.ex:8443/p/@at/f?k=Q_4#F_5"
        .parse()
        .unwrap();
    let ldbg = format!(
        "{:?}",
        Link {
            url,
            headers,
            expires_at: None
        }
    );
    let mut entry = e("a.mp3", false, 1, None);
    entry.sign = "S_3".into();
    let edbg = format!("{entry:?}");
    let info = format!(
        "{:?}",
        FileInfo {
            entry,
            raw_url: "https://U_7:P_1@cdn.ex/f?k=Q_4#F_5".into()
        }
    );
    let cpw = Config::new(
        "http://U_7:P_1@ol.test/p?k=Q_4#F_5".parse().unwrap(),
        "r",
        "P_1",
    );
    let ctok = Config::with_token(ol(), "T_2");
    let cli = format!("{:?}", Client::new(ctok.clone()).unwrap());
    let ea = format!(
        "{}",
        Error::Api {
            code: 500,
            path: "/a".into(),
            message: "B_8".into()
        }
    );
    let eh = format!(
        "{}",
        Error::Http {
            status: 500,
            path: "/a".into(),
            body: "B_8".into()
        }
    );
    let el = format!(
        "{}",
        Error::Login {
            code: 401,
            message: "T_2".into()
        }
    );
    assert!(ldbg.contains("https://cdn.ex:8443/p/@at/f") && edbg.contains("signed: true"));
    for o in [
        ldbg,
        edbg,
        info,
        format!("{cpw:?}"),
        format!("{ctok:?}"),
        cli,
        ea,
        eh,
        el,
    ] {
        assert!(sec.iter().all(|s| !o.contains(s)), "{o}");
    }
}
#[test]
fn digest_algebra_and_hex() {
    let mut r = Rng::new();
    for _ in 0..40 {
        let mut es = Vec::new();
        for _ in 0..1 + r.usize(12) {
            let (s, ns) = (r.next() % 1_000_000, r.usize(1_000_000_000) as u32);
            let p = Some(ST::UNIX_EPOCH + Duration::new(s, ns));
            let m = Some(ST::UNIX_EPOCH - Duration::new(1 + s % 999, 7));
            let ts = [None, Some(ST::UNIX_EPOCH), p, m];
            es.push(e(
                &format!("f{}", r.usize(5)),
                r.next() & 1 == 1,
                r.next() % 1000,
                ts[r.usize(4)],
            ));
        }
        let d0 = w(es.clone(), "/a").digest();
        let hx = d0.to_string();
        assert!(hx.len() == 64 && hx.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(ListingDigest::from_bytes(*d0.as_bytes()), d0);
        assert_eq!(ListingDigest::from_hex(&hx), Some(d0));
        assert_eq!(ListingDigest::from_hex(&hx.to_ascii_uppercase()), Some(d0));
        let mut perm = es.clone();
        (1..perm.len())
            .rev()
            .for_each(|i| perm.swap(i, r.usize(i + 1)));
        perm.iter_mut().for_each(|x| {
            x.sign = "s".into();
            x.hashes.insert("md5".into(), "x".into());
        });
        let mut dup = es.clone();
        dup.push(es[0].clone());
        es[0].size = es[0].size.wrapping_add(1);
        assert!(
            w(perm, "/b").digest() == d0
                && w(dup, "/a").digest() != d0
                && w(es, "/a").digest() != d0
        );
    }
    let (ns, ep, d) = (Duration::from_nanos(100), ST::UNIX_EPOCH, |xs| {
        w(xs, "/d").digest()
    });
    let ds = [
        d(vec![e("a", false, 1, None)]),
        d(vec![e("a", false, 1, Some(ep))]),
        d(vec![e("a", false, 1, Some(ep + ns))]),
        d(vec![e("a", false, 1, Some(ep - ns))]),
        d(vec![e("a", true, 1, None)]),
        d(vec![e("ab", false, 0, None), e("c", false, 0, None)]),
        d(vec![e("a", false, 0, None), e("bc", false, 0, None)]),
    ];
    (0..7).for_each(|i| assert!(ds[i + 1..].iter().all(|b| ds[i] != *b)));
    let (p63, p65, g64) = ("a".repeat(63), "a".repeat(65), "g".repeat(64));
    let (pl, e32, e62) = (
        format!("+{}", "0".repeat(63)),
        "é".repeat(32),
        format!("{}é", "a".repeat(62)),
    );
    for s in ["", &p63, &p65, &g64, &pl, &e32, &e62] {
        assert!(ListingDigest::from_hex(s).is_none());
    }
}
