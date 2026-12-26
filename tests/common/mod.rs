//! Shared black-box harness: fake OpenList server, raw TCP fault server, and PRNG.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use bytes::Bytes;
use openlist_client::{Auth, Client, Config, Error};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use url::Url;

pub const USER: &str = "r";
pub const PASS: &str = "p";
pub const UA: &str = "fake-ua";

pub fn u(s: impl AsRef<str>) -> Url {
    s.as_ref().parse().unwrap()
}
pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
pub fn gate() -> (Arc<Notify>, Arc<Notify>) {
    (Arc::new(Notify::new()), Arc::new(Notify::new()))
}
pub fn pw() -> Auth {
    let (username, password) = (USER.into(), PASS.into());
    Auth::Password { username, password }
}
pub fn ent(n: &str, is_dir: bool, sz: u64) -> Value {
    json!({"name": n, "size": sz, "is_dir": is_dir, "modified": "2024-05-01T20:00:00+08:00"})
}
pub fn tag<T>(r: &Result<T, Error>) -> String {
    let Err(e) = r else { return "Ok".into() };
    format!("{e:?}").split([' ', '{']).next().unwrap().into()
}
pub fn ck<T>(r: &Result<T, Error>, exp: &str) {
    assert_eq!(tag(r), exp);
}
pub struct Rng(pub u64, u64);
impl Rng {
    pub fn new() -> Self {
        let v = std::env::var("OPENLIST_TEST_SEED").ok();
        let s = v.and_then(|x| x.parse().ok()).unwrap_or(0x5EED_0F11);
        Self(s, s)
    }
    pub fn next(&mut self) -> u64 {
        self.1 = self.1.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.1 ^ (self.1 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn usize(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}
#[derive(Clone)]
pub enum Reply {
    Raw(u16, Option<(&'static str, String)>, Vec<u8>),
    Gate(Arc<Notify>, Arc<Notify>, Option<Box<Reply>>),
    Hook(Arc<dyn Fn(&mut Fake) + Send + Sync>),
}
impl Reply {
    pub fn pass() -> Self {
        Self::Hook(Arc::new(|_| {}))
    }
    pub fn env(c: i64, m: &str, d: Value) -> Self {
        let b = serde_json::to_vec(&json!({"code": c, "message": m, "data": d})).unwrap();
        Self::Raw(200, Some(("content-type", "application/json".into())), b)
    }
    pub fn st(st: u16, b: impl Into<Vec<u8>>) -> Self {
        Self::Raw(st, None, b.into())
    }
    pub fn ra(st: u16, s: impl Into<String>) -> Self {
        Self::Raw(st, Some(("Retry-After", s.into())), b"w".to_vec())
    }
    pub fn loc(st: u16, l: impl Into<String>) -> Self {
        Self::Raw(st, Some(("location", l.into())), vec![])
    }
    pub fn gate(a: &Arc<Notify>, r: &Arc<Notify>, t: Option<Self>) -> Self {
        Self::Gate(Arc::clone(a), Arc::clone(r), t.map(Box::new))
    }
}
#[derive(Default)]
pub struct Fake {
    pub tree: HashMap<String, Vec<Value>>,
    pub replies: HashMap<(String, String), VecDeque<Reply>>,
    pub tokens: Vec<String>,
    pub guest: bool,
    pub issued: usize,
    pub hits: HashMap<(String, String), usize>,
    pub reqs: Vec<(String, HeaderMap, Vec<u8>)>,
    pub serial: usize,
    pub flight: usize,
    pub peak: usize,
}
#[derive(Clone)]
pub struct Server {
    st: Arc<Mutex<Fake>>,
    pub url: String,
    pub port: u16,
}
impl Server {
    pub fn st(&self) -> MutexGuard<'_, Fake> {
        self.st.lock().unwrap()
    }
    pub fn other(&self) -> String {
        format!("http://localhost:{}", self.port)
    }
    pub fn put(&self, p: &str, es: Vec<Value>) {
        self.st().tree.insert(p.into(), es);
    }
    pub fn r1(&self, ep: &str, p: &str, r: Reply) {
        self.rn(ep, p, 1, r);
    }
    pub fn rn(&self, ep: &str, p: &str, n: usize, r: Reply) {
        let mut s = self.st();
        let q = s.replies.entry((ep.into(), p.into())).or_default();
        (0..n).for_each(|_| q.push_back(r.clone()));
    }
    pub fn hits(&self, ep: &str, p: &str) -> usize {
        *self.st().hits.get(&(ep.into(), p.into())).unwrap_or(&0)
    }
    pub fn reset(&self) {
        let mut s = self.st();
        *s = Fake::default();
        s.tokens.push("tok".into());
    }
    pub fn cli(&self, auth: Auth, f: impl FnOnce(&mut Config)) -> Client {
        let mut c = Config::anonymous(u(&self.url));
        (c.auth, c.retry_delay, c.local_links) = (auth, ms(1), true);
        (c.link_rate, c.mutate_rate) = (1000.0, 1000.0);
        f(&mut c);
        Client::new(c).unwrap()
    }
    pub fn tok(&self, f: impl FnOnce(&mut Config)) -> Client {
        self.cli(Auth::Token("tok".into()), f)
    }
}
pub async fn start() -> Server {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (p, st) = (l.local_addr().unwrap().port(), Arc::default());
    let (srv, app) = (
        Server {
            st,
            url: format!("http://127.0.0.1:{p}"),
            port: p,
        },
        Router::new(),
    );
    srv.reset();
    let app = app.fallback(dispatch).with_state(srv.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    srv
}
pub async fn raw_tcp(sc: Vec<Vec<(Duration, Vec<u8>)>>) -> (String, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (u, h) = (
        format!("http://{}", l.local_addr().unwrap()),
        Arc::new(AtomicUsize::new(0)),
    );
    let (hc, mut q) = (Arc::clone(&h), VecDeque::from(sc));
    let last = q.back().cloned().unwrap_or_default();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            if s.read(&mut [0u8; 4096]).await.unwrap_or(0) == 0 {
                continue;
            }
            hc.fetch_add(1, Ordering::SeqCst);
            for (d, ch) in q.pop_front().unwrap_or_else(|| last.clone()) {
                tokio::time::sleep(d).await;
                if ch.is_empty() || s.write_all(&ch).await.is_err() {
                    break;
                }
            }
        }
    });
    (u, h)
}
fn env(c: i64, m: &str, d: Value) -> Response {
    Json(json!({"code": c, "message": m, "data": d})).into_response()
}
fn raw(st: u16, hdr: Option<(&'static str, String)>, body: Vec<u8>) -> Response {
    let mut r = (StatusCode::from_u16(st).unwrap(), body).into_response();
    if let Some((k, v)) = hdr {
        r.headers_mut().append(k, v.parse().unwrap());
    }
    r
}
async fn dispatch(
    State(srv): State<Server>,
    OriginalUri(uri): OriginalUri,
    m: Method,
    h: HeaderMap,
    b: Bytes,
) -> Response {
    let rp = uri.path().to_owned();
    let rel = rp.strip_prefix("/openlist").unwrap_or(&rp);
    let v: Value = serde_json::from_slice(&b).unwrap_or_default();
    let sf = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let hdr = |k| h.get(k).and_then(|x| x.to_str().ok());
    let (ep, key, auth) = match (&m, rel) {
        (&Method::POST, "/api/auth/login") => ("login", "/".into(), false),
        (&Method::POST, "/api/fs/list") => ("list", sf("path"), true),
        (&Method::POST, "/api/fs/get") => ("get", sf("path"), true),
        (&Method::POST, "/api/fs/link") => ("link", sf("path"), true),
        (&Method::PUT, "/api/fs/put") => {
            let p = percent_encoding::percent_decode(h["file-path"].as_bytes());
            ("put", p.decode_utf8().unwrap().into_owned(), true)
        }
        (&Method::POST, "/api/fs/remove") => ("remove", sf("dir"), true),
        (&Method::POST, "/api/fs/mkdir") => ("mkdir", sf("path"), true),
        (&Method::POST, "/api/fs/move") => ("move", sf("src_dir"), true),
        (&Method::POST, "/api/fs/rename") => ("rename", sf("path"), true),
        (&Method::GET, p) if p.starts_with("/files/") => ("file", p[6..].into(), false),
        (&Method::GET, p) if p.starts_with("/d/") => ("d", p[2..].into(), false),
        (&Method::GET, p) if p.starts_with("/raw/") => ("raw", p[4..].into(), false),
        _ => ("any", rp.clone(), false),
    };
    let mut t = {
        let mut s = srv.st();
        s.reqs.push((rp, h.clone(), b.to_vec()));
        if ep == "list" {
            s.flight += 1;
            s.peak = s.peak.max(s.flight);
        }
        let k = (ep.to_owned(), key.clone());
        *s.hits.entry(k.clone()).or_default() += 1;
        s.replies.get_mut(&k).and_then(VecDeque::pop_front)
    };
    if let Some(Reply::Gate(a, r, n)) = t {
        a.notify_one();
        r.notified().await;
        t = n.map(|x| *x);
    }
    let mut s = srv.st();
    if ep == "list" {
        s.flight -= 1;
    }
    match t {
        Some(Reply::Hook(f)) => f(&mut s),
        Some(Reply::Raw(st, hdr, b)) => return raw(st, hdr, b),
        _ => {}
    }
    let tok = hdr(header::AUTHORIZATION);
    if auth && !tok.map_or(s.guest, |t| s.tokens.iter().any(|x| x == t)) {
        return env(401, "token is expired", Value::Null);
    }
    let (par, nm) = key.rsplit_once('/').unwrap_or(("/", ""));
    let es = s.tree.get(if par.is_empty() { "/" } else { par });
    let found = es.and_then(|x| x.iter().find(|f| f["name"] == nm)).cloned();
    let nf = || env(500, "object not found", Value::Null);
    match ep {
        "login" if v["username"] == USER && v["password"] == PASS => {
            s.issued += 1;
            let t = format!("token-{}", s.issued);
            s.tokens.push(t.clone());
            env(200, "ok", json!({"token": t}))
        }
        "login" => env(400, "bad creds", Value::Null),
        "list" => s.tree.get(&key).map_or_else(nf, |es| {
            let pg = v["page"].as_u64().unwrap_or(1) as usize;
            let pp = v["per_page"].as_u64().unwrap_or(0) as usize;
            let step = if pp == 0 { usize::MAX } else { pp };
            let a = (pg - 1).saturating_mul(step).min(es.len());
            let sl = &es[a..a.saturating_add(step).min(es.len())];
            env(200, "ok", json!({"content": sl, "total": es.len()}))
        }),
        "get" => {
            let x = if key == "/" {
                Some(ent("", true, 0))
            } else {
                found
            };
            let Some(mut d) = x else { return nf() };
            let u = if key == "/" {
                "".into()
            } else {
                format!("{}/files{key}", srv.url)
            };
            d["raw_url"] = json!(u);
            env(200, "ok", d)
        }
        "link" if found.is_some() => {
            s.serial += 1;
            let u = format!("{}/files{key}?serial={}", srv.url, s.serial);
            env(200, "ok", json!({"url": u, "header": {"User-Agent": [UA]}}))
        }
        "link" => nf(),
        "put" => {
            assert!(h["as-task"] == "false" && h["overwrite"] == "false");
            assert_eq!(h["content-type"], "application/octet-stream");
            env(200, "ok", Value::Null)
        }
        "remove" => {
            let ns: Vec<String> = serde_json::from_value(v["names"].clone()).unwrap();
            let Some(es) = s.tree.get_mut(&key) else {
                return nf();
            };
            es.retain(|e| !ns.iter().any(|n| e["name"] == *n));
            let b = key.trim_end_matches('/').to_owned();
            for n in &ns {
                let (r, p) = (format!("{b}/{n}"), format!("{b}/{n}/"));
                s.tree.retain(|k, _| k != &r && !k.starts_with(&p));
            }
            env(200, "ok", Value::Null)
        }
        "mkdir" => {
            let parent = if par.is_empty() { "/" } else { par };
            let Some(es) = s.tree.get_mut(parent) else {
                return nf();
            };
            if !es.iter().any(|e| e["name"] == nm) {
                es.push(ent(nm, true, 0));
            }
            s.tree.entry(key).or_default();
            env(200, "ok", Value::Null)
        }
        "move" => {
            let dst = sf("dst_dir");
            let ns: Vec<String> = serde_json::from_value(v["names"].clone()).unwrap();
            if !s.tree.contains_key(&key) || !s.tree.contains_key(&dst) {
                return nf();
            }
            let mut moved = Vec::new();
            if let Some(es) = s.tree.get_mut(&key) {
                for n in &ns {
                    if let Some(pos) = es.iter().position(|e| e["name"] == *n) {
                        moved.push(es.remove(pos));
                    }
                }
            }
            if moved.len() != ns.len() {
                return nf();
            }
            s.tree.get_mut(&dst).unwrap().extend(moved);
            let sb = key.trim_end_matches('/').to_owned();
            let db = dst.trim_end_matches('/').to_owned();
            for n in &ns {
                let (old_r, old_p) = (format!("{sb}/{n}"), format!("{sb}/{n}/"));
                let new_r = format!("{db}/{n}");
                let reloc: Vec<_> = s
                    .tree
                    .keys()
                    .filter(|k| *k == &old_r || k.starts_with(&old_p))
                    .cloned()
                    .collect();
                for k in reloc {
                    if let Some(val) = s.tree.remove(&k) {
                        let new_k = format!("{new_r}{}", &k[old_r.len()..]);
                        s.tree.insert(new_k, val);
                    }
                }
            }
            env(200, "ok", Value::Null)
        }
        "rename" => {
            let new_name = sf("name");
            let parent = if par.is_empty() { "/" } else { par };
            let Some(es) = s.tree.get_mut(parent) else {
                return nf();
            };
            let Some(item) = es.iter_mut().find(|e| e["name"] == nm) else {
                return nf();
            };
            item["name"] = json!(new_name);
            let pb = parent.trim_end_matches('/').to_owned();
            let (old_r, old_p, new_r) =
                (key.clone(), format!("{key}/"), format!("{pb}/{new_name}"));
            let reloc: Vec<_> = s
                .tree
                .keys()
                .filter(|k| *k == &old_r || k.starts_with(&old_p))
                .cloned()
                .collect();
            for k in reloc {
                if let Some(val) = s.tree.remove(&k) {
                    let new_k = format!("{new_r}{}", &k[old_r.len()..]);
                    s.tree.insert(new_k, val);
                }
            }
            env(200, "ok", Value::Null)
        }
        "file" if hdr(header::USER_AGENT) != Some(UA) => StatusCode::FORBIDDEN.into_response(),
        "file" => {
            let out = format!("contents of {key}").into_bytes();
            let Some(r) = hdr(header::RANGE) else {
                return out.into_response();
            };
            let i: usize = r[6..r.len() - 1].parse().unwrap();
            let cr = format!("bytes {i}-{}/{}", out.len() - 1, out.len());
            raw(206, Some(("content-range", cr)), out[i..].to_vec())
        }
        "d" if found.is_some() => {
            let l = format!("{}/raw{key}", srv.other());
            raw(302, Some(("location", l)), vec![])
        }
        "d" => StatusCode::NOT_FOUND.into_response(),
        "raw" => format!("contents of {key}").into_response(),
        _ => "ok".into_response(),
    }
}
