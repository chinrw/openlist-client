//! Guarded file transfers, SSRF protection, and unified redirect handling.

use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, sync::{Arc, OnceLock}, time::{Duration, SystemTime}};
use bytes::Bytes;
use futures_util::stream::{Stream, StreamExt};
use reqwest::{StatusCode, dns::{Addrs, Name, Resolve, Resolving}, header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderValue, LOCATION, PROXY_AUTHORIZATION, RETRY_AFTER}};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::{Host, Url};
use crate::{Config, Error, admission::{Admission, RequestClass, WaitBudget, retry_after}, error::{clean_body, error_prefix}};

const MAX_REDIRECTS: usize = 10;

/// A response from the provider for [`crate::Client::open`] or [`crate::Client::open_url`].
pub struct Transfer { response: reqwest::Response, permit: OwnedSemaphorePermit, path: String }
impl Transfer {
    pub(crate) fn new(response: reqwest::Response, permit: OwnedSemaphorePermit, path: impl Into<String>) -> Self { Self { response, permit, path: path.into() } }
    pub fn status(&self) -> StatusCode { self.response.status() }
    pub fn headers(&self) -> &HeaderMap { self.response.headers() }
    pub async fn error_for_status(mut self) -> Result<Self, Error> {
        let st = self.status();
        if st.is_success() { return Ok(self); }
        Err(Error::Http { status: st.as_u16(), path: self.path, body: clean_body(&error_prefix(&mut self.response).await) })
    }
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> { self.response.chunk().await.map_err(|e| Error::transport("<transfer>", e)) }
    pub fn into_stream(self) -> impl Stream<Item = Result<Bytes, Error>> + Send + 'static {
        let permit = self.permit;
        self.response.bytes_stream().map(move |c| { let _s = &permit; c.map_err(|e| Error::transport("<transfer>", e)) })
    }
}
impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Transfer").field("status", &self.status()).finish_non_exhaustive() }
}

#[inline] fn is_local_v4(v4: Ipv4Addr) -> bool { v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 0 }

/// Loopback, link-local, "this network", IPv6 local multicast, and IPv4-embedding
/// transition prefixes (`::ffff:0:0/96`, `::/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`,
/// `64:ff9b:1::/48`, `2002::/16`). RFC1918/ULA and public addresses remain allowed.
pub(crate) fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => {
            let (s, v4) = (v6.segments(), |hi, lo| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
            if s[0] == 0x2002 { return is_local_v4(v4(s[1], s[2])); }
            if matches!(s[..6], [0, 0, 0, 0, 0, 0 | 0xffff] | [0, 0, 0, 0, 0xffff, 0] | [0x0064, 0xff9b, 0, 0, 0, 0])
                || s[..3] == [0x0064, 0xff9b, 1] { return v6.is_loopback() || is_local_v4(v4(s[6], s[7])); }
            (s[0] & 0xffc0) == 0xfe80 || matches!(s[0] & 0xff0f, 0xff01 | 0xff02)
        }
    }
}

#[inline]
pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme() && a.port_or_known_default() == b.port_or_known_default()
        && matches!((a.host_str(), b.host_str()), (Some(x), Some(y)) if x.trim_end_matches('.').eq_ignore_ascii_case(y.trim_end_matches('.')))
}

fn is_localhost(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    n.eq_ignore_ascii_case("localhost") || n.rsplit_once('.').is_some_and(|(_, t)| t.eq_ignore_ascii_case("localhost"))
}

fn safe_path_segments(path: &str) -> bool {
    let hex = |b: u8| match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None };
    for seg in path.as_bytes().split(|&b| b == b'/') {
        let (mut i, mut len, mut dots) = (0, 0usize, true);
        while i < seg.len() {
            let b = if seg[i] == b'%' && i + 2 < seg.len() && let (Some(h), Some(l)) = (hex(seg[i + 1]), hex(seg[i + 2])) { i += 3; (h << 4) | l } else { i += 1; seg[i - 1] };
            if b == b'/' || b == b'\\' { return false; }
            dots &= b == b'.'; len += 1;
        }
        if dots && (len == 1 || len == 2) { return false; }
    }
    true
}

#[derive(Clone)] pub(crate) struct Guard { base: Url, local_links: bool }
impl Guard {
    pub(crate) fn new(base: Url, local_links: bool) -> Self { Self { base, local_links } }
    pub(crate) fn allows(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") { return false; }
        let Some(host) = url.host() else { return false };
        if self.local_links || same_origin(url, &self.base) { return true; }
        match host { Host::Ipv4(v4) => !is_local_v4(v4), Host::Ipv6(v6) => !is_local(IpAddr::V6(v6)), Host::Domain(n) => !is_localhost(n) }
    }
    pub(crate) fn is_openlist(&self, url: &Url) -> bool { same_origin(url, &self.base) && url.path().starts_with(self.base.path()) && safe_path_segments(url.path()) }
    fn trusts_origin(&self, url: &Url) -> bool { self.local_links || same_origin(url, &self.base) }
}

struct Resolver { openlist_host: Option<String> }
impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let trusted = self.openlist_host.as_deref().is_some_and(|h| host.trim_end_matches('.').eq_ignore_ascii_case(h));
        Box::pin(async move {
            let found = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let kept: Vec<SocketAddr> = if trusted { found.collect() } else { found.filter(|a| !is_local(a.ip())).collect() };
            if kept.is_empty() { return Err(format!("{host} has no address outside this machine").into()); }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

pub(crate) fn requested_pause(resp: &reqwest::Response, fallback: Duration) -> Option<Duration> {
    matches!(resp.status().as_u16(), 429 | 503).then(|| retry_after(resp.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok()), SystemTime::now()).unwrap_or(fallback))
}
fn redirect_target(resp: &reqwest::Response) -> Option<Url> {
    if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) { return None; }
    let next = resp.url().join(resp.headers().get(LOCATION)?.to_str().ok()?).ok()?;
    matches!(next.scheme(), "http" | "https").then_some(next)
}
pub(crate) fn local_target(path: &str) -> Error { Error::protocol(path, "the link points at a local address") }

pub(crate) struct TransferEngine {
    pub(crate) guard: Guard, user_agent: String, timeout: Duration, transfers: Arc<Semaphore>,
    trusted: OnceLock<Result<reqwest::Client, String>>, untrusted: OnceLock<Result<reqwest::Client, String>>,
}
impl TransferEngine {
    pub(crate) fn new(config: &Config, base: Url) -> Self {
        Self { guard: Guard::new(base, config.local_links), user_agent: config.user_agent.clone(), timeout: config.request_timeout,
            transfers: Arc::new(Semaphore::new(config.max_transfers)), trusted: OnceLock::new(), untrusted: OnceLock::new() }
    }
    fn build_client(&self, resolver: Option<Resolver>) -> Result<reqwest::Client, String> {
        let mut b = reqwest::Client::builder().user_agent(&self.user_agent).redirect(reqwest::redirect::Policy::none())
            .no_proxy().connect_timeout(self.timeout).read_timeout(self.timeout);
        if let Some(r) = resolver { b = b.dns_resolver(Arc::new(r)); }
        b.build().map_err(|e| e.without_url().to_string())
    }
    fn client_for(&self, url: &Url, path: &str) -> Result<&reqwest::Client, Error> {
        let slot = if self.guard.trusts_origin(url) {
            self.trusted.get_or_init(|| self.build_client((!self.guard.local_links).then(||
                Resolver { openlist_host: Some(self.guard.base.host_str().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase()) })))
        } else { self.untrusted.get_or_init(|| self.build_client(Some(Resolver { openlist_host: None }))) };
        slot.as_ref().map_err(|msg| Error::protocol(path, msg.clone()))
    }
    pub(crate) async fn slot(&self, admission: &Admission, budget: &mut WaitBudget) -> Result<OwnedSemaphorePermit, Error> {
        loop {
            admission.wait_transfer_cooldown(budget).await?;
            let permit = match Arc::clone(&self.transfers).try_acquire_owned() { Ok(p) => p, Err(_) => Arc::clone(&self.transfers).acquire_owned().await.expect("semaphore") };
            if admission.cooldown_left().is_zero() && admission.transfer_cooldown_left().is_zero() { return Ok(permit); }
            drop(permit);
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fetch(&self, admission: &Arc<Admission>, budget: &mut WaitBudget, permit: OwnedSemaphorePermit,
        start: &Url, headers: &HeaderMap, fixed_path: Option<&str>, token: Option<HeaderValue>, retry_delay: Duration) -> Result<Transfer, Error> {
        let (openlist_hops, mut url, mut authorized, mut credentials) = (fixed_path.is_none(), start.clone(), fixed_path.is_none(), true);
        for hop in 0..=MAX_REDIRECTS {
            let path = fixed_path.unwrap_or_else(|| url.path());
            if hop > 0 && !self.guard.allows(&url) { return Err(local_target(path)); }
            let openlist = openlist_hops && self.guard.is_openlist(&url);
            authorized &= openlist; credentials &= same_origin(&url, start);
            let mut hop_headers = headers.clone();
            if !credentials { for n in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] { hop_headers.remove(n); } }
            if authorized && let Some(ref val) = token { hop_headers.insert(AUTHORIZATION, val.clone()); }
            let api_permit = if openlist {
                Some(loop {
                    admission.wait_transfer_cooldown(budget).await?;
                    let p = admission.acquire(RequestClass::Link, budget).await?;
                    if admission.transfer_cooldown_left().is_zero() { break p; }
                    drop(p);
                })
            } else { if hop > 0 { admission.wait_transfer_cooldown(budget).await?; } None };
            let mut resp = self.client_for(&url, path)?.get(url.clone()).headers(hop_headers).send().await.map_err(|e| Error::transport(path, e))?;
            drop(api_permit);
            if let Some(delay) = requested_pause(&resp, retry_delay) {
                let left = if openlist { admission.extend_cooldown(delay); delay.max(admission.cooldown_left()) }
                    else { admission.extend_transfer_cooldown(delay); delay.max(admission.transfer_cooldown_left()) };
                if !budget.covers(left) { return Err(Error::RateLimited); }
            }
            if openlist {
                let st = resp.status();
                if st.is_success() || st.is_redirection() { admission.on_success(RequestClass::Link); } else {
                    let err = Error::Http { status: st.as_u16(), path: url.path().to_owned(), body: clean_body(&error_prefix(&mut resp).await) };
                    if err.signals_throttle(RequestClass::Link) { admission.on_throttle(RequestClass::Link); }
                    return Err(err);
                }
            }
            match redirect_target(&resp) { Some(next) => url = next, None => return Ok(Transfer::new(resp, permit, path)) }
        }
        Err(Error::protocol(fixed_path.unwrap_or_else(|| url.path()), "too many redirects"))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use super::*;

    fn next(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB); z ^ (z >> 31)
    }

    #[test]
    fn is_local_transition_prefix_fuzz_and_boundaries() {
        for ip in ["127.0.0.1", "127.8.9.10", "169.254.169.254", "0.0.0.0", "0.1.2.3", "::1", "::", "fe80::1", "febf:ffff::1",
            "ff01::1", "ff02::1", "ff12::fb", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1", "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::127.0.0.1", "64:ff9b:1:cafe::169.254.0.1", "2002:7f00:0001::1", "2002:a9fe:a9fe::1"] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["192.168.1.10", "10.0.0.1", "172.16.0.1", "8.8.8.8", "fd00::1", "fec0::1", "ff0e::1", "2001:db8::1",
            "::ffff:192.168.1.1", "::ffff:8.8.8.8", "::ffff:0:8.8.8.8", "64:ff9b::808:808", "64:ff9b:1::8.8.8.8", "2002:0808:0808::1", "2002:c0a8:0101::1"] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
        let mut seed = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5EED_0F11_5700_7201);
        for case in 0..400 {
            let v4 = match case % 8 {
                0 => Ipv4Addr::new(127, next(&mut seed) as u8, next(&mut seed) as u8, next(&mut seed) as u8),
                1 => Ipv4Addr::new(169, 254, next(&mut seed) as u8, next(&mut seed) as u8),
                2 => Ipv4Addr::new(0, next(&mut seed) as u8, next(&mut seed) as u8, next(&mut seed) as u8),
                3 => Ipv4Addr::new(10, next(&mut seed) as u8, next(&mut seed) as u8, next(&mut seed) as u8),
                4 => Ipv4Addr::new(192, 168, next(&mut seed) as u8, next(&mut seed) as u8),
                _ => Ipv4Addr::from(next(&mut seed) as u32),
            };
            let exp = v4.octets()[0] == 127 || v4.octets()[0] == 0 || (v4.octets()[0] == 169 && v4.octets()[1] == 254);
            let (hi, lo, sub) = ((u32::from(v4) >> 16) as u16, u32::from(v4) as u16, next(&mut seed) as u16);
            assert_eq!(is_local(IpAddr::V4(v4)), exp, "seed={seed} v4={v4}");
            for v6 in [Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo), Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo),
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo), Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, hi, lo),
                Ipv6Addr::new(0x0064, 0xff9b, 1, sub, 0, 0, hi, lo), Ipv6Addr::new(0x2002, hi, lo, sub, 0, 0, 0, 1)] {
                assert_eq!(is_local(IpAddr::V6(v6)), exp, "seed={seed} v4={v4} v6={v6}");
            }
            assert!(is_local(IpAddr::V6(Ipv6Addr::new(0xfe80 | ((next(&mut seed) as u16) & 0x003f), sub, 0, 0, 0, 0, 0, 1))));
        }
    }

    #[test]
    fn guard_origin_scheme_port_and_traversal_invariants() {
        let u = |s: &str| Url::parse(s).unwrap();
        let g = Guard::new(u("http://127.0.0.1:5244/"), false);
        assert!(g.allows(&u("http://127.0.0.1:5244/d/f")) && g.allows(&u("http://192.168.1.10/n")) && g.allows(&u("https://cdn.example/f")));
        for bad in ["http://127.0.0.1:9000/", "https://127.0.0.1:5244/d/f", "file:///etc/passwd", "ftp://127.0.0.1:5244/f",
            "http://localhost:5244/", "http://sub.localhost:5244/", "http://[2002:7f00:0001::1]/", "http://[64:ff9b:1::127.0.0.1]/"] {
            assert!(!g.allows(&u(bad)), "allowed {bad}");
        }
        let lh = Guard::new(u("http://LOCALHOST.:5244/openlist/"), false);
        assert!(lh.allows(&u("http://localhost:5244/d/f")) && lh.allows(&u("http://localhost.:5244/d/f")));
        assert!(!lh.allows(&u("http://localhost.:6379/")) && !lh.allows(&u("https://localhost:5244/openlist/f")));
        assert!(lh.is_openlist(&u("http://localhost.:5244/openlist/a%20b/f")) && !lh.is_openlist(&u("http://localhost:5244/openlist-x/f")));
        for bad in ["/openlist/%2e%2e/x", "/openlist/%2e%2e%2fx", "/openlist/..%2fx", "/openlist/a%5cb"] { assert!(!lh.is_openlist(&u(&format!("http://localhost:5244{bad}"))), "bad={bad}"); }
        for raw in ["/openlist/%2E/x", "/openlist/%2e%2e/x", "/openlist/a%2fb", "/openlist/a%5cb"] { assert!(!safe_path_segments(raw), "raw={raw}"); }
        let lan = Guard::new(u("http://openlist.lan:5244/"), false);
        assert!(lan.trusts_origin(&u("http://OPENLIST.LAN.:5244/d/f")) && !lan.trusts_origin(&u("http://openlist.lan:6379/")) && !lan.trusts_origin(&u("https://openlist.lan:5244/")));
        let v6 = Guard::new(u("http://[::1]:5244/"), false);
        assert!(v6.allows(&u("http://[0:0::1]:5244/d/f")) && !v6.allows(&u("http://[0:0::1]:6379/")));
        let open = Guard::new(u("http://127.0.0.1:5244/"), true);
        assert!(open.allows(&u("http://169.254.169.254/")) && !open.allows(&u("file:///etc/passwd")));
    }
}
