//! Guarded file transfers, SSRF protection, and unified redirect handling.
use crate::admission::{Admission, RequestClass, WaitBudget, retry_after};
use crate::error::{clean_body, error_prefix};
use crate::{Config, Error};
use bytes::Bytes;
use futures_util::stream::{Stream, StreamExt};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{
    AUTHORIZATION, COOKIE, HeaderMap, HeaderValue, LOCATION, PROXY_AUTHORIZATION, RETRY_AFTER,
};
use reqwest::{StatusCode, redirect::Policy};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::{Host, Url};

/// A response from the provider for [`crate::Client::open`] or [`crate::Client::open_url`].
pub struct Transfer(reqwest::Response, OwnedSemaphorePermit, String);
impl Transfer {
    pub fn status(&self) -> StatusCode {
        self.0.status()
    }
    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }
    pub async fn error_for_status(mut self) -> Result<Self, Error> {
        let st = self.status();
        if st.is_success() {
            return Ok(self);
        }
        Err(Error::Http {
            status: st.as_u16(),
            path: self.2,
            body: clean_body(&error_prefix(&mut self.0).await),
        })
    }
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        self.0
            .chunk()
            .await
            .map_err(|e| Error::transport("<transfer>", e))
    }
    pub fn into_stream(self) -> impl Stream<Item = Result<Bytes, Error>> + Send + 'static {
        let p = self.1;
        self.0.bytes_stream().map(move |c| {
            let _p = &p;
            c.map_err(|e| Error::transport("<transfer>", e))
        })
    }
}
impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfer")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

fn local_v4(v: Ipv4Addr) -> bool {
    v.is_loopback() || v.is_link_local() || v.octets()[0] == 0
}
/// Blocks loopback, link-local, "this network", IPv6 local multicast, and embedded-IPv4 prefixes.
pub(crate) fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => local_v4(v),
        IpAddr::V6(a) => {
            let (s, v4) = (a.segments(), |h, l| {
                local_v4(Ipv4Addr::from((u32::from(h) << 16) | u32::from(l)))
            });
            if s[0] == 0x2002 {
                return v4(s[1], s[2]);
            }
            let nat = s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || s[..3] == [0x64, 0xff9b, 1];
            if nat
                || matches!(
                    s[..6],
                    [0, 0, 0, 0, 0, 0 | 0xffff] | [0, 0, 0, 0, 0xffff, 0]
                )
            {
                return a.is_loopback() || v4(s[6], s[7]);
            }
            (s[0] & 0xffc0) == 0xfe80 || matches!(s[0] & 0xff0f, 0xff01 | 0xff02)
        }
    }
}
fn host(u: &Url) -> Option<&str> {
    u.host_str().map(|x| x.trim_end_matches('.'))
}
pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.port_or_known_default() == b.port_or_known_default()
        && host(a)
            .zip(host(b))
            .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
}
fn is_localhost(n: &str) -> bool {
    let n = n.trim_end_matches('.');
    n.rsplit_once('.')
        .map_or(n, |x| x.1)
        .eq_ignore_ascii_case("localhost")
}
fn safe_path(p: &str) -> bool {
    let hx = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    p.as_bytes().split(|&b| b == b'/').all(|seg| {
        let (mut i, mut len, mut dots) = (0, 0, true);
        while i < seg.len() {
            let mut b = seg[i];
            i += 1;
            if b == b'%'
                && i + 1 < seg.len()
                && let (Some(h), Some(l)) = (hx(seg[i]), hx(seg[i + 1]))
            {
                (b, i) = ((h << 4) | l, i + 2);
            }
            if b == b'/' || b == b'\\' {
                return false;
            }
            (dots, len) = (dots && b == b'.', len + 1);
        }
        !(dots && (len == 1 || len == 2))
    })
}
fn filter_addrs(it: impl Iterator<Item = SocketAddr>, ok: bool) -> Vec<SocketAddr> {
    if ok {
        it.collect()
    } else {
        it.filter(|a| !is_local(a.ip())).collect()
    }
}

pub(crate) struct Guard {
    base: Url,
    local: bool,
}
impl Guard {
    pub(crate) fn allows(&self, u: &Url) -> bool {
        let Some(h) = matches!(u.scheme(), "http" | "https")
            .then(|| u.host())
            .flatten()
        else {
            return false;
        };
        self.local
            || same_origin(u, &self.base)
            || match h {
                Host::Ipv4(v) => !local_v4(v),
                Host::Ipv6(v) => !is_local(v.into()),
                Host::Domain(n) => !is_localhost(n),
            }
    }
    pub(crate) fn is_openlist(&self, u: &Url) -> bool {
        same_origin(u, &self.base) && u.path().starts_with(self.base.path()) && safe_path(u.path())
    }
}
struct Resolver(Option<String>);
impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let (h, ok) = (
            name.as_str().to_owned(),
            self.0
                .as_deref()
                .is_some_and(|x| name.as_str().trim_end_matches('.').eq_ignore_ascii_case(x)),
        );
        Box::pin(async move {
            let kept = filter_addrs(tokio::net::lookup_host((h.as_str(), 0)).await?, ok);
            if kept.is_empty() {
                return Err(format!("{h} has no address outside this machine").into());
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

pub(crate) fn requested_pause(r: &reqwest::Response, fb: Duration) -> Option<Duration> {
    let hdr = r.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok());
    matches!(r.status().as_u16(), 429 | 503)
        .then(|| retry_after(hdr, SystemTime::now()).unwrap_or(fb))
}
pub(crate) fn local_target(p: &str) -> Error {
    Error::protocol(p, "the link points at a local address")
}

pub(crate) struct TransferEngine {
    pub(crate) guard: Guard,
    ua: String,
    timeout: Duration,
    transfers: Arc<Semaphore>,
    clients: [OnceLock<Result<reqwest::Client, String>>; 2],
}
impl TransferEngine {
    pub(crate) fn new(cfg: &Config, base: Url) -> Self {
        Self {
            guard: Guard {
                base,
                local: cfg.local_links,
            },
            ua: cfg.user_agent.clone(),
            timeout: cfg.request_timeout,
            transfers: Arc::new(Semaphore::new(cfg.max_transfers)),
            clients: Default::default(),
        }
    }
    fn client(&self, u: &Url, p: &str) -> Result<&reqwest::Client, Error> {
        let tr = self.guard.local || same_origin(u, &self.guard.base);
        self.clients[usize::from(tr)]
            .get_or_init(|| {
                let b = reqwest::Client::builder()
                    .user_agent(&self.ua)
                    .redirect(Policy::none())
                    .no_proxy()
                    .connect_timeout(self.timeout)
                    .read_timeout(self.timeout);
                let r = (!tr || !self.guard.local).then(|| {
                    Resolver(tr.then(|| {
                        host(&self.guard.base)
                            .unwrap_or_default()
                            .to_ascii_lowercase()
                    }))
                });
                match r {
                    Some(r) => b.dns_resolver(Arc::new(r)),
                    None => b,
                }
                .build()
                .map_err(|e| e.without_url().to_string())
            })
            .as_ref()
            .map_err(|m| Error::protocol(p, m.clone()))
    }
    pub(crate) async fn slot(
        &self,
        adm: &Admission,
        b: &mut WaitBudget,
    ) -> Result<OwnedSemaphorePermit, Error> {
        loop {
            adm.wait_transfer_cooldown(b).await?;
            let p = self.transfers.clone().acquire_owned().await.expect("open");
            if adm.cooldown_left().is_zero() && adm.transfer_cooldown_left().is_zero() {
                return Ok(p);
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fetch(
        &self,
        adm: &Admission,
        b: &mut WaitBudget,
        permit: OwnedSemaphorePermit,
        start: &Url,
        hdrs: &HeaderMap,
        fixed: Option<&str>,
        tok: Option<HeaderValue>,
        retry: Duration,
    ) -> Result<Transfer, Error> {
        let (hops, mut url, mut auth, mut creds) =
            (fixed.is_none(), start.clone(), fixed.is_none(), true);
        for hop in 0..=10 {
            let path = fixed.unwrap_or_else(|| url.path());
            if hop > 0 && !self.guard.allows(&url) {
                return Err(local_target(path));
            }
            let ol = hops && self.guard.is_openlist(&url);
            (auth, creds) = (auth && ol, creds && same_origin(&url, start));
            let mut h = hdrs.clone();
            if !creds {
                for n in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] {
                    h.remove(n);
                }
            }
            if auth && let Some(v) = &tok {
                h.insert(AUTHORIZATION, v.clone());
            }
            let api = if ol {
                Some(loop {
                    adm.wait_transfer_cooldown(b).await?;
                    let p = adm.acquire(RequestClass::Link, b).await?;
                    if adm.transfer_cooldown_left().is_zero() {
                        break p;
                    }
                })
            } else {
                if hop > 0 {
                    adm.wait_transfer_cooldown(b).await?;
                }
                None
            };
            let mut resp = self
                .client(&url, path)?
                .get(url.clone())
                .headers(h)
                .send()
                .await
                .map_err(|e| Error::transport(path, e))?;
            drop(api);
            if let Some(d) = requested_pause(&resp, retry) {
                let left = if ol {
                    adm.extend_cooldown(d);
                    d.max(adm.cooldown_left())
                } else {
                    adm.extend_transfer_cooldown(d);
                    d.max(adm.transfer_cooldown_left())
                };
                if !b.covers(left) {
                    return Err(Error::RateLimited);
                }
            }
            if ol {
                let st = resp.status();
                if st.is_success() || st.is_redirection() {
                    adm.on_success(RequestClass::Link);
                } else {
                    let e = Error::Http {
                        status: st.as_u16(),
                        path: url.path().into(),
                        body: clean_body(&error_prefix(&mut resp).await),
                    };
                    if e.signals_throttle(RequestClass::Link) {
                        adm.on_throttle(RequestClass::Link);
                    }
                    return Err(e);
                }
            }
            if matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308)
                && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
                && let Ok(next) = resp.url().join(loc)
                && matches!(next.scheme(), "http" | "https")
            {
                url = next;
                continue;
            }
            return Ok(Transfer(resp, permit, path.into()));
        }
        Err(Error::protocol(
            fixed.unwrap_or_else(|| url.path()),
            "too many redirects",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[tokio::test]
    async fn guard_is_local_resolver_and_suffix_invariants() {
        let lo = "127.0.0.1 169.254.169.254 0.0.0.0 ::1 :: fe80::1 febf:ffff::1 ff01::1 ff02::1 ff12::fb ::ffff:127.0.0.1 ::127.0.0.1 ::ffff:0:127.0.0.1 64:ff9b::127.0.0.1 64:ff9b:1:cafe::169.254.0.1 2002:7f00:0001::1";
        let ok = "192.168.1.10 10.0.0.1 8.8.8.8 fd00::1 fec0::1 ff0e::1 ::ffff:192.168.1.1 ::ffff:0:8.8.8.8 64:ff9b::808:808 64:ff9b:1::8.8.8.8 2002:0808:0808::1";
        assert!(
            lo.split_whitespace()
                .all(|ip| is_local(ip.parse().unwrap()))
        );
        assert!(
            ok.split_whitespace()
                .all(|ip| !is_local(ip.parse().unwrap()))
        );
        let mut s: u64 = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x7201);
        let mut r = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s >> 32
        };
        for c in 0..400 {
            let v4 = match c % 4 {
                0 => Ipv4Addr::new(127, r() as u8, 0, 1),
                1 => Ipv4Addr::new(169, 254, r() as u8, 1),
                2 => Ipv4Addr::new(0, r() as u8, 0, 1),
                _ => Ipv4Addr::from(r() as u32),
            };
            let (o, h, l, sub) = (
                v4.octets(),
                (u32::from(v4) >> 16) as u16,
                u32::from(v4) as u16,
                r() as u16,
            );
            let exp = o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254);
            let chk = |segs| assert_eq!(is_local(Ipv6Addr::from(segs).into()), exp);
            assert_eq!(is_local(v4.into()), exp);
            chk([0, 0, 0, 0, 0, 0xffff, h, l]);
            chk([0, 0, 0, 0, 0, 0, h, l]);
            chk([0, 0, 0, 0, 0xffff, 0, h, l]);
            chk([0x64, 0xff9b, 0, 0, 0, 0, h, l]);
            chk([0x64, 0xff9b, 1, sub, 0, 0, h, l]);
            chk([0x2002, h, l, sub, 0, 0, 0, 1]);
        }
        let u = |x: &str| Url::parse(x).unwrap();
        let mk = |x| Guard {
            base: u(x),
            local: false,
        };
        let (g, lh) = (
            mk("http://127.0.0.1:5244/"),
            mk("http://LOCALHOST.:5244/openlist/"),
        );
        assert!(g.allows(&u("http://127.0.0.1:5244/d/f")) && g.allows(&u("http://192.168.1.10/n")));
        assert!("http://127.0.0.1:9000/ https://127.0.0.1:5244/d/f file:///etc/passwd http://localhost:5244/ http://sub.localhost:5244/ http://[2002:7f00:0001::1]/".split_whitespace().all(|b| !g.allows(&u(b))));
        assert!(
            lh.allows(&u("http://localhost:5244/d/f")) && !lh.allows(&u("http://localhost.:6379/"))
        );
        assert!(
            lh.is_openlist(&u("http://localhost.:5244/openlist/a/f"))
                && !lh.is_openlist(&u("http://localhost:5244/openlist/%2e%2e/x"))
        );
        assert!(
            ["/openlist/%2E/x", "/openlist/a%2fb", "/openlist/a%5cb"]
                .iter()
                .all(|x| !safe_path(x))
        );
        assert!(
            is_localhost("LOCALHOST.")
                && is_localhost("a.localhost.")
                && !is_localhost("notlocalhost")
                && !is_localhost("localhost.example")
        );
        let a: Vec<SocketAddr> =
            "127.0.0.1:80 169.254.169.254:80 [::1]:80 [64:ff9b:1::127.0.0.1]:80 93.184.216.34:80"
                .split_whitespace()
                .map(|s| s.parse().unwrap())
                .collect();
        assert_eq!(
            (
                filter_addrs(a.iter().copied(), false),
                filter_addrs(a.clone().into_iter(), true).len()
            ),
            (vec![a[4]], 5)
        );
        assert!(
            Resolver(None)
                .resolve("LOCALHOST.".parse().unwrap())
                .await
                .is_err()
        );
        assert!(
            Resolver(Some("localhost".into()))
                .resolve("LOCALHOST.".parse().unwrap())
                .await
                .is_ok()
        );
    }
}
