//! Shared black-box harness: programmable fake OpenList server, raw TCP fault
//! server, and deterministic SplitMix64 PRNG (`OPENLIST_TEST_SEED`).
#![allow(dead_code)]

use std::{collections::{HashMap, VecDeque}, net::SocketAddr, sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, time::Duration};
use axum::{Json, Router, extract::{OriginalUri, State}, http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header}, response::{IntoResponse, Response}};
use bytes::Bytes;
use openlist_client::{Client, Config};
use serde_json::{Value, json};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::Notify};

pub const USER: &str = "reader";
pub const PASSWORD: &str = "synthetic-password";
pub const LINK_UA: &str = "fake-provider-ua";

#[derive(Clone, Debug)]
pub struct Rng { seed: u64, state: u64 }
impl Rng {
    pub fn new() -> Self {
        let seed = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5EED_0F11_5700_0001);
        Self { seed, state: seed }
    }
    pub fn seed(&self) -> u64 { self.seed }
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.state ^ (self.state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn usize(&mut self, n: usize) -> usize { (self.next_u64() as usize) % n }
    pub fn bool(&mut self) -> bool { self.next_u64() & 1 == 1 }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T { &xs[self.usize(xs.len())] }
    pub fn shuffle<T>(&mut self, xs: &mut [T]) { for i in (1..xs.len()).rev() { xs.swap(i, self.usize(i + 1)); } }
}

#[derive(Clone, Debug)]
pub struct RecordedReq { pub method: String, pub path: String, pub headers: HeaderMap, pub body: Vec<u8> }

#[derive(Clone)]
pub enum Reply {
    Pass, Code(i64, String), Status(u16, Vec<(String, String)>, Vec<u8>), Json(Value),
    Delay(Duration, Box<Reply>), Gate(Arc<Notify>, Arc<Notify>, Box<Reply>), Hook(Arc<dyn Fn(&Fake) + Send + Sync>, Box<Reply>),
}
impl Reply {
    pub fn code(c: i64, m: &str) -> Self { Self::Code(c, m.into()) }
    pub fn status(st: u16, b: impl Into<Vec<u8>>) -> Self { Self::Status(st, vec![], b.into()) }
    pub fn status_hdr(st: u16, k: &str, v: &str, b: impl Into<Vec<u8>>) -> Self { Self::Status(st, vec![(k.into(), v.into())], b.into()) }
    pub fn redirect(st: u16, loc: impl Into<String>) -> Self { Self::Status(st, vec![("location".into(), loc.into())], vec![]) }
    pub fn ok_data(d: Value) -> Self { Self::Json(json!({"code": 200, "message": "ok", "data": d})) }
    pub fn gate(a: &Arc<Notify>, r: &Arc<Notify>, then: Self) -> Self { Self::Gate(Arc::clone(a), Arc::clone(r), Box::new(then)) }
    pub fn hook(f: impl Fn(&Fake) + Send + Sync + 'static, then: Self) -> Self { Self::Hook(Arc::new(f), Box::new(then)) }
}

#[derive(Clone)]
pub struct FakeFile { pub name: String, pub is_dir: bool, pub size: u64, pub modified: String, pub sign: String }
pub fn file(name: &str, size: u64) -> FakeFile { FakeFile { name: name.into(), is_dir: false, size, modified: "2024-05-01T20:00:00+08:00".into(), sign: String::new() } }
pub fn dir(name: &str) -> FakeFile { FakeFile { name: name.into(), is_dir: true, size: 0, modified: "2024-05-01T20:00:00+08:00".into(), sign: String::new() } }

#[derive(Default)]
struct FakeState {
    tree: HashMap<String, Vec<FakeFile>>,
    replies: HashMap<(String, String), VecDeque<Reply>>,
    tokens: Vec<String>,
    guest: bool,
    issued: usize,
    hits: HashMap<(String, String), usize>,
    reqs: Vec<RecordedReq>,
    link_serial: usize,
    link_expiration: Option<i64>,
}

#[derive(Default)]
pub struct Fake { st: Mutex<FakeState>, list_in_flight: AtomicUsize, pub list_peak: AtomicUsize, addr: Mutex<Option<SocketAddr>> }
impl Fake {
    pub fn put(&self, p: &str, es: Vec<FakeFile>) { self.st.lock().unwrap().tree.insert(p.into(), es); }
    pub fn push_entry(&self, p: &str, e: FakeFile) { self.st.lock().unwrap().tree.entry(p.into()).or_default().push(e); }
    pub fn remove_dir(&self, p: &str) { self.st.lock().unwrap().tree.remove(p); }
    pub fn reply(&self, ep: &str, p: &str, r: Reply) { self.st.lock().unwrap().replies.entry((ep.into(), p.into())).or_default().push_back(r); }
    pub fn reply_n(&self, ep: &str, p: &str, n: usize, r: Reply) { for _ in 0..n { self.reply(ep, p, r.clone()); } }
    pub fn hits(&self, ep: &str, p: &str) -> usize { self.st.lock().unwrap().hits.get(&(ep.into(), p.into())).copied().unwrap_or(0) }
    pub fn reqs(&self) -> Vec<RecordedReq> { self.st.lock().unwrap().reqs.clone() }
    pub fn clear_reqs(&self) { self.st.lock().unwrap().reqs.clear(); }
    pub fn logins(&self) -> usize { self.st.lock().unwrap().issued }
    pub fn accept_token(&self, t: &str) { self.st.lock().unwrap().tokens.push(t.into()); }
    pub fn enable_guest(&self) { self.st.lock().unwrap().guest = true; }
    pub fn expire_tokens(&self) { self.st.lock().unwrap().tokens.clear(); }
    pub fn set_link_expiration(&self, e: Option<i64>) { self.st.lock().unwrap().link_expiration = e; }
    pub fn reset(&self) { *self.st.lock().unwrap() = FakeState::default(); self.list_peak.store(0, Ordering::SeqCst); }
    pub fn other_host(&self) -> String { format!("http://localhost:{}", self.addr.lock().unwrap().unwrap().port()) }
    fn base(&self) -> String { format!("http://{}", self.addr.lock().unwrap().unwrap()) }
    fn take(&self, ep: &str, p: &str) -> Option<Reply> {
        let mut s = self.st.lock().unwrap();
        let k = (ep.to_owned(), p.to_owned());
        *s.hits.entry(k.clone()).or_default() += 1;
        s.replies.get_mut(&k)?.pop_front()
    }
    fn auth_ok(&self, h: &HeaderMap) -> bool {
        let s = self.st.lock().unwrap();
        h.get(header::AUTHORIZATION).map_or(s.guest, |v| v.to_str().is_ok_and(|t| s.tokens.iter().any(|x| x == t)))
    }
    fn find(&self, p: &str) -> Option<FakeFile> {
        let (d, n) = p.rsplit_once('/')?;
        self.st.lock().unwrap().tree.get(if d.is_empty() { "/" } else { d })?.iter().find(|f| f.name == n).cloned()
    }
}

pub struct Server { pub fake: Arc<Fake>, pub url: String, pub port: u16 }
impl Server {
    fn base(&self, mut c: Config) -> Config { c.retry_delay = Duration::from_millis(1); c.link_rate = 1000.0; c.mutate_rate = 1000.0; c.local_links = true; c }
    pub fn config(&self) -> Config { self.base(Config::new(self.url.parse().unwrap(), USER, PASSWORD)) }
    pub fn token_config(&self, t: &str) -> Config { self.base(Config::with_token(self.url.parse().unwrap(), t)) }
    pub fn guest_config(&self) -> Config { self.base(Config::anonymous(self.url.parse().unwrap())) }
    pub fn client(&self) -> Client { Client::new(self.config()).unwrap() }
    pub fn tok_client(&self, t: &str) -> Client { Client::new(self.token_config(t)).unwrap() }
}

pub async fn start() -> Server {
    let fake = Arc::new(Fake::default());
    let app = Router::new().fallback(dispatch).with_state(Arc::clone(&fake));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    *fake.addr.lock().unwrap() = Some(addr);
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Server { fake, url: format!("http://{addr}"), port: addr.port() }
}

pub async fn raw_tcp_server(scripts: Vec<Vec<(Duration, Vec<u8>)>>) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, hits) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
    let (seen, mut q) = (Arc::clone(&hits), VecDeque::from(scripts));
    let h = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") { if let Ok(b) = s.read_u8().await { head.push(b); } else { break; } }
            let cl = String::from_utf8_lossy(&head).lines().find_map(|ln| {
                let (k, v) = ln.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
            }).unwrap_or(0);
            let _ = s.read_exact(&mut vec![0u8; cl]).await;
            seen.fetch_add(1, Ordering::SeqCst);
            let steps = if q.len() > 1 { q.pop_front().unwrap() } else { q.front().cloned().unwrap_or_default() };
            for (d, ch) in steps {
                if !d.is_zero() { tokio::time::sleep(d).await; }
                if ch.is_empty() || s.write_all(&ch).await.is_err() { break; }
            }
        }
    });
    (format!("http://{addr}"), hits, h)
}

pub async fn local_sink() -> (String, Arc<AtomicUsize>) {
    let (hits, l) = (Arc::new(AtomicUsize::new(0)), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    let (c, url) = (Arc::clone(&hits), format!("http://{}", l.local_addr().unwrap()));
    tokio::spawn(async move { axum::serve(l, Router::new().fallback(move || { c.fetch_add(1, Ordering::SeqCst); async { "secret" } })).await.unwrap() });
    (url, hits)
}

fn ok(d: Value) -> Response { Json(json!({"code": 200, "message": "success", "data": d})).into_response() }
fn code(c: i64, m: &str) -> Response { Json(json!({"code": c, "message": m, "data": null})).into_response() }
fn ej(f: &FakeFile) -> Value { json!({"name": f.name, "size": f.size, "is_dir": f.is_dir, "modified": f.modified, "sign": f.sign, "hash_info": null}) }

async fn run_reply(fake: &Fake, mut reply: Reply) -> Option<Response> {
    loop {
        match reply {
            Reply::Pass => return None,
            Reply::Code(c, m) => return Some(code(c, &m)),
            Reply::Json(v) => return Some(Json(v).into_response()),
            Reply::Status(st, hdrs, body) => {
                let mut res = (StatusCode::from_u16(st).unwrap(), body).into_response();
                for (k, v) in hdrs { res.headers_mut().append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(&v).unwrap()); }
                return Some(res);
            }
            Reply::Delay(d, n) => { tokio::time::sleep(d).await; reply = *n; }
            Reply::Gate(a, r, n) => { a.notify_one(); r.notified().await; reply = *n; }
            Reply::Hook(f, n) => { f(fake); reply = *n; }
        }
    }
}

async fn dispatch(State(f): State<Arc<Fake>>, OriginalUri(u): OriginalUri, m: Method, h: HeaderMap, b: Bytes) -> Response {
    let raw = u.path().to_owned();
    f.st.lock().unwrap().reqs.push(RecordedReq { method: m.as_str().into(), path: raw.clone(), headers: h.clone(), body: b.to_vec() });
    let rel = if raw.starts_with("/openlist/") { &raw["/openlist".len()..] } else { &raw };
    let v: Value = serde_json::from_slice(&b).unwrap_or_default();
    let sf = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    match (m, rel) {
        (Method::POST, "/api/auth/login") => {
            if let Some(r) = f.take("login", "/") && let Some(res) = run_reply(&f, r).await { return res; }
            if v["username"] != USER || v["password"] != PASSWORD { return code(400, "bad creds"); }
            let mut s = f.st.lock().unwrap(); s.issued += 1;
            let tok = format!("token-{}", s.issued); s.tokens.push(tok.clone()); ok(json!({"token": tok}))
        }
        (Method::POST, "/api/fs/list") => {
            let p = sf("path");
            let cur = f.list_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            f.list_peak.fetch_max(cur, Ordering::SeqCst);
            let custom = match f.take("list", &p) { Some(r) => run_reply(&f, r).await, None => None };
            f.list_in_flight.fetch_sub(1, Ordering::SeqCst);
            if let Some(res) = custom { return res; }
            if !f.auth_ok(&h) { return code(401, "token is expired"); }
            let Some(es) = f.st.lock().unwrap().tree.get(&p).cloned() else { return code(500, "object not found"); };
            let (total, page, pp) = (es.len(), v["page"].as_u64().unwrap_or(1) as usize, match v["per_page"].as_u64().unwrap_or(0) as usize { 0 => usize::MAX, n => n });
            let start = (page - 1).saturating_mul(pp).min(total);
            ok(json!({"content": es[start..start.saturating_add(pp).min(total)].iter().map(ej).collect::<Vec<_>>(), "total": total, "provider": "Fake"}))
        }
        (Method::POST, "/api/fs/get") | (Method::POST, "/api/fs/link") => {
            let (ep, p) = (if rel.ends_with("get") { "get" } else { "link" }, sf("path"));
            if let Some(r) = f.take(ep, &p) && let Some(res) = run_reply(&f, r).await { return res; }
            if !f.auth_ok(&h) { return code(401, "token is expired"); }
            if ep == "get" && p == "/" && f.st.lock().unwrap().tree.contains_key("/") {
                let mut d = ej(&dir("")); d["raw_url"] = json!(""); return ok(d);
            }
            let Some(found) = f.find(&p) else { return code(500, "object not found"); };
            if ep == "get" { let mut d = ej(&found); d["raw_url"] = json!(format!("{}/files{p}", f.base())); return ok(d); }
            let (n, exp) = { let mut s = f.st.lock().unwrap(); s.link_serial += 1; (s.link_serial, s.link_expiration) };
            ok(json!({"url": format!("{}/files{p}?serial={n}", f.base()), "header": {"User-Agent": [LINK_UA]}, "Expiration": exp}))
        }
        (Method::PUT, "/api/fs/put") => {
            let p = percent_encoding::percent_decode(h["file-path"].as_bytes()).decode_utf8().unwrap().into_owned();
            if let Some(r) = f.take("put", &p) && let Some(res) = run_reply(&f, r).await { return res; }
            if !f.auth_ok(&h) { return code(401, "token is expired"); }
            assert!([("as-task", "false"), ("overwrite", "false"), ("content-type", "application/octet-stream")].iter().all(|(k, v)| h[*k] == *v));
            ok(Value::Null)
        }
        (Method::POST, "/api/fs/remove") => {
            let d = sf("dir");
            if let Some(r) = f.take("remove", &d) && let Some(res) = run_reply(&f, r).await { return res; }
            if !f.auth_ok(&h) { return code(401, "token is expired"); }
            let names: Vec<String> = serde_json::from_value(v["names"].clone()).unwrap();
            let mut s = f.st.lock().unwrap();
            let Some(es) = s.tree.get_mut(&d) else { return code(500, "object not found"); };
            es.retain(|e| !names.contains(&e.name));
            let base = d.trim_end_matches('/').to_owned();
            for n in &names { let r = format!("{base}/{n}"); s.tree.retain(|k, _| k != &r && !k.starts_with(&format!("{r}/"))); }
            ok(Value::Null)
        }
        (Method::GET, p) if p.starts_with("/files/") => {
            let full = &p["/files".len()..];
            if let Some(r) = f.take("file", full) && let Some(res) = run_reply(&f, r).await { return res; }
            if h.get(header::USER_AGENT).and_then(|v| v.to_str().ok()) != Some(LINK_UA) { return StatusCode::FORBIDDEN.into_response(); }
            let out = format!("contents of {full}").into_bytes();
            if let Some(r) = h.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                let s: usize = r.trim_start_matches("bytes=").trim_end_matches('-').parse().unwrap();
                return (StatusCode::PARTIAL_CONTENT, [(header::CONTENT_RANGE, format!("bytes {s}-{}/{}", out.len() - 1, out.len()))], out[s..].to_vec()).into_response();
            }
            out.into_response()
        }
        (Method::GET, p) if p.starts_with("/d/") || p.starts_with("/raw/") => {
            let (ep, full) = if let Some(s) = p.strip_prefix("/d") { ("d", s) } else { ("raw", &p["/raw".len()..]) };
            if let Some(r) = f.take(ep, full) && let Some(res) = run_reply(&f, r).await { return res; }
            if ep == "raw" { return format!("contents of {full}").into_response(); }
            if f.find(full).is_none() { return StatusCode::NOT_FOUND.into_response(); }
            (StatusCode::FOUND, [(header::LOCATION, format!("{}/raw{full}", f.other_host()))]).into_response()
        }
        _ => if let Some(r) = f.take("any", &raw).or_else(|| f.take("any", "*")) && let Some(res) = run_reply(&f, r).await { res } else { "ok".into_response() },
    }
}
