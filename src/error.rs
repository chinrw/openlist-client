//! Failures and how callers and the retry loop classify them.

use crate::admission::RequestClass;
use std::fmt::Write;

#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{path} does not exist on OpenList")]
    NotFound { path: String },
    #[error("OpenList answered code {code} for {path}")]
    Api {
        code: i64,
        path: String,
        message: String,
    },
    #[error("HTTP {status} for {path}")]
    Http {
        status: u16,
        path: String,
        body: String,
    },
    #[error("request for {path} failed: {message}")]
    Transport {
        path: String,
        message: String,
        retryable: bool,
    },
    #[error("OpenList login failed (code {code})")]
    Login { code: i64, message: String },
    #[error("OpenList is throttling requests beyond the wait budget")]
    RateLimited,
    #[error("too many link requests are waiting for OpenList")]
    Busy,
    #[error("listing of {path} is incomplete: got {got} of {total} entries")]
    Incomplete {
        path: String,
        got: usize,
        total: u64,
    },
    #[error("unexpected response for {path}: {message}")]
    Protocol { path: String, message: String },
    #[error("invalid OpenList path {path:?}")]
    InvalidPath { path: String },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    NotFound,
    Unavailable,
    Upstream,
}
pub(crate) const NOT_FOUND_MARKER: &str = "object not found";
const MARKERS: [&str; 4] = ["770004", "访问上限", "访问频繁", "违规内容"];
impl Error {
    pub fn kind(&self) -> ErrorKind {
        if matches!(self, Self::NotFound { .. }) {
            return ErrorKind::NotFound;
        }
        let up = self.is_blocked()
            || matches!(self, Self::InvalidPath { .. })
            || matches!(self, Self::Api { code, .. } if *code != 401 && *code < 500);
        if up {
            ErrorKind::Upstream
        } else {
            ErrorKind::Unavailable
        }
    }
    pub(crate) fn signals_throttle(&self, class: RequestClass) -> bool {
        let (lk, r) = (class == RequestClass::Link, self.is_retryable());
        let th = |s: &str| MARKERS[..3].iter().any(|m| s.contains(m));
        matches!(self, Self::Api { code, message: s, .. } if th(s) || (lk && *code == 500 && r))
            || matches!(self, Self::Http { status, body: s, .. } if th(s) || (lk && *status >= 500 && r))
    }
    pub fn is_retryable(&self) -> bool {
        let ok = |s: &str| !self.is_blocked() && !s.contains(NOT_FOUND_MARKER);
        matches!(
            self,
            Self::Transport {
                retryable: true,
                ..
            }
        ) || matches!(self, Self::Api { code: 500, message: s, .. } if ok(s))
            || matches!(self, Self::Http { status: 408 | 429 | 500 | 502..=504 | 506..=599, body: s, .. } if ok(s))
    }
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Api { message: s, .. } | Self::Http { body: s, .. } if s.contains(MARKERS[3]))
    }
    pub(crate) fn is_auth_expired(&self) -> bool {
        matches!(self, Self::Api { code: 401, .. })
    }
    pub(crate) fn protocol(p: &str, m: impl Into<String>) -> Self {
        let (path, message) = (p.into(), m.into());
        Self::Protocol { path, message }
    }
    pub(crate) fn transport(p: &str, e: reqwest::Error) -> Self {
        let retryable =
            e.is_timeout() || e.is_connect() || e.is_body() || e.is_decode() || e.is_request();
        let (e, path, mut message) = (e.without_url(), p.into(), String::new());
        let _ = write!(message, "{e}");
        let mut src = std::error::Error::source(&e);
        while let Some(c) = src {
            let _ = write!(message, ": {c}");
            src = c.source();
        }
        Self::Transport {
            path,
            message,
            retryable,
        }
    }
}
pub(crate) async fn error_prefix(r: &mut reqwest::Response) -> Vec<u8> {
    let mut b = Vec::new();
    while b.len() < 65_536
        && let Ok(Some(c)) = r.chunk().await
    {
        b.extend_from_slice(&c[..c.len().min(65_536 - b.len())]);
    }
    b
}
/// Strips HTML tags/comments, collapses whitespace, caps at 1024 chars, keeps markers, redacts URLs.
pub(crate) fn clean_body(b: &[u8]) -> String {
    let (mut out, mut i, mut chars, mut sp, mut trunc) = (String::new(), 0, 0, false, false);
    let (mut lim, mut found) = ([usize::MAX; 2], 0u8);
    while let Some((ch, st)) = next_ch(b, &mut i, &mut lim) {
        if ch.is_whitespace() || ch.is_control() {
            sp |= chars > 0;
            continue;
        }
        if chars + usize::from(sp) >= 1024 {
            (i, trunc) = (st, true);
            break;
        }
        if sp {
            out.push(' ');
        }
        out.push(ch);
        (chars, sp) = (chars + 1 + usize::from(sp), false);
    }
    if trunc {
        let (mut buf, kp) = ([0u8; 32], out.len().min(15));
        buf[..kp].copy_from_slice(&out.as_bytes()[out.len() - kp..]);
        let n = kp + fill(b, i, sp, &mut lim, &mut buf[kp..]);
        found |= bits(&buf[..n], false);
        while i < b.len() && found != 31 {
            while i < b.len() && !b"<7o\xE8".contains(&b[i]) {
                i += 1;
            }
            if b.get(i) == Some(&b'<') {
                i = skip_tag(b, i, &mut lim).unwrap_or(i + 1);
                continue;
            }
            if let Some(&nx) = b.get(i + 1)
                && matches!(
                    (b[i], nx),
                    (b'7', b'7') | (b'o', b'b') | (0xE8, 0xAE | 0xBF) | (_, b'<')
                )
            {
                let n = fill(b, i, false, &mut lim, &mut buf[..16]);
                found |= bits(&buf[..n], true);
            }
            i += 1;
        }
    }
    let has_url = scheme_pos(&out).is_some();
    if !trunc && !has_url {
        return out;
    }
    found |= bits(out.as_bytes(), false);
    let mut res = if has_url { redact_urls(&out) } else { out };
    for (bit, m) in MARKERS.iter().chain(&[NOT_FOUND_MARKER]).enumerate() {
        if found & (1 << bit) != 0 && !res.contains(m) {
            let _ = write!(res, " ... {m}");
        }
    }
    res
}
fn bits(h: &[u8], start: bool) -> u8 {
    MARKERS
        .iter()
        .chain(&[NOT_FOUND_MARKER])
        .enumerate()
        .fold(0, |acc, (bit, m)| {
            let x = m.as_bytes();
            let hit = if start {
                h.starts_with(x)
            } else {
                h.windows(x.len()).any(|w| w == x)
            };
            acc | (u8::from(hit) << bit)
        })
}
fn fill(b: &[u8], mut k: usize, mut s: bool, lim: &mut [usize; 2], d: &mut [u8]) -> usize {
    let (mut n, mut tmp) = (0, [0u8; 4]);
    while n < d.len()
        && let Some((ch, _)) = next_ch(b, &mut k, lim)
    {
        if ch.is_whitespace() || ch.is_control() {
            s = true;
            continue;
        }
        if s {
            (d[n], n, s) = (b' ', n + 1, false);
        }
        let u = ch.encode_utf8(&mut tmp).as_bytes();
        let t = u.len().min(d.len() - n);
        d[n..n + t].copy_from_slice(&u[..t]);
        n += t;
    }
    n
}
fn next_ch(b: &[u8], i: &mut usize, lim: &mut [usize; 2]) -> Option<(char, usize)> {
    while b.get(*i) == Some(&b'<')
        && let Some(e) = skip_tag(b, *i, lim)
    {
        *i = e;
    }
    let (st, c) = (*i, *b.get(*i)?);
    if c < 0x80 {
        *i += 1;
        return Some((c as char, st));
    }
    let u = b[st..b.len().min(st + 4)].utf8_chunks().next()?;
    let (ch, n) = u
        .valid()
        .chars()
        .next()
        .map_or(('\u{FFFD}', u.invalid().len()), |c| (c, c.len_utf8()));
    *i += n;
    Some((ch, st))
}
fn skip_tag(b: &[u8], i: usize, lim: &mut [usize; 2]) -> Option<usize> {
    let a = b.get(i + 1..)?;
    if i >= lim[0] {
        return None;
    }
    if let Some(c) = a.strip_prefix(b"!--") {
        if i >= lim[1] {
            return None;
        }
        return c
            .windows(3)
            .position(|w| w == b"-->")
            .map(|e| i + 7 + e)
            .or_else(|| {
                lim[1] = i;
                None
            });
    }
    if a.first()
        .is_some_and(|x| x.is_ascii_alphabetic() || b"/!?".contains(x))
    {
        if let Some(p) = a.iter().position(|&x| x == b'>' || x == b'<') {
            return (a[p] == b'>').then_some(i + 2 + p);
        }
        lim[0] = i;
    }
    None
}
fn scheme_pos(s: &str) -> Option<usize> {
    s.match_indices("://").find_map(|(e, _)| {
        [5, 4]
            .into_iter()
            .find(|&n| e >= n && s.as_bytes()[e - n..e].eq_ignore_ascii_case(&b"https"[..n]))
            .map(|n| e - n)
    })
}
fn redact_urls(p: &str) -> String {
    let (mut out, mut in_u, mut q) = (String::new(), false, None);
    for w in p.split(' ') {
        let b = w.as_bytes();
        if let Some(c) = q {
            if b.contains(&c) {
                q = None;
            }
            continue;
        }
        let tok = if let Some(i) = scheme_pos(w) {
            in_u = true;
            if i > 0 && b"\"'".contains(&b[i - 1]) && !b[i..].contains(&b[i - 1]) {
                q = Some(b[i - 1]);
            }
            "<url>"
        } else if in_u
            && b.iter()
                .enumerate()
                .any(|(j, &c)| b"?#&".contains(&c) && j + 1 < b.len())
        {
            continue;
        } else {
            in_u = false;
            w
        };
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn error_algebra() {
        let cs = [
            RequestClass::List,
            RequestClass::Link,
            RequestClass::Mutate,
            RequestClass::Control,
        ];
        for m in [
            "",
            "770004",
            "访问上限",
            "违规内容",
            NOT_FOUND_MARKER,
            "770004 违规内容",
        ] {
            let (p, nf, th) = (
                m.contains(MARKERS[3]),
                m.contains(NOT_FOUND_MARKER),
                MARKERS[..3].iter().any(|k| m.contains(k)),
            );
            for code in [200, 400, 401, 500, 502] {
                let (e, r) = (
                    Error::Api {
                        code,
                        path: "/a".into(),
                        message: format!("{m} C"),
                    },
                    code == 500 && !p && !nf,
                );
                assert!(
                    !e.to_string().contains('C')
                        && e.is_blocked() == p
                        && e.is_retryable() == r
                        && e.kind()
                            == if (code == 401 || code >= 500) && !p {
                                ErrorKind::Unavailable
                            } else {
                                ErrorKind::Upstream
                            }
                );
                assert!(cs.iter().all(|&c| e.signals_throttle(c)
                    == (th || (c == RequestClass::Link && code == 500 && r))));
            }
            for status in [200, 403, 408, 429, 500, 502, 505, 506] {
                let (e, r) = (
                    Error::Http {
                        status,
                        path: "/a".into(),
                        body: format!("{m} C"),
                    },
                    matches!(status, 408 | 429 | 500 | 502..=504 | 506..=599) && !p && !nf,
                );
                assert!(
                    !e.to_string().contains('C')
                        && e.is_blocked() == p
                        && e.is_retryable() == r
                        && e.kind()
                            == if p {
                                ErrorKind::Upstream
                            } else {
                                ErrorKind::Unavailable
                            }
                );
                assert!(cs.iter().all(|&c| e.signals_throttle(c)
                    == (th || (c == RequestClass::Link && status >= 500 && r))));
            }
        }
    }
    #[test]
    fn clean_body_fuzz() {
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_0F11_5700_0001u64);
        let mut r = |n: usize| {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            (((z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB)) >> 31) as usize % n
        };
        for (a, b) in [
            (&b" a \n\t b\x1b[2K "[..], "a b [2K"),
            (b"<p>object <b>not\nfound</b></p>", "object not found"),
            ("a<b: 违规内容".as_bytes(), "a<b: 违规内容"),
            (b"<!-- cut 770004", "<!-- cut 770004"),
            (b"<!-- hi -->ok", "ok"),
            (b"HTTPS://cdn.ex/770004", "<url> ... 770004"),
            (
                br#"{"url": "https://cdn.ex/f?s=1", "error": "forbidden"}"#,
                r#"{"url": <url> "error": "forbidden"}"#,
            ),
            (b"'https://cdn.ex/f'. next", "<url> next"),
            (b"url=\"https://cdn.ex/a b\" ok", "<url> ok"),
            (
                b"GET https://cdn.ex/f err: status=403 a=1",
                "GET <url> err: status=403 a=1",
            ),
        ] {
            assert_eq!(clean_body(a), b);
        }
        let mut late = b"<div>pad</div>".repeat(4500);
        late.extend("<p>违规<i>内容</i> o<b>bject\n\u{00a0}not found</b></p>".bytes());
        assert!(
            clean_body(&late).contains(MARKERS[3]) && clean_body(&late).contains(NOT_FOUND_MARKER)
        );
        assert!(
            clean_body(format!("{}object not found", "a".repeat(1020)).as_bytes())
                .ends_with("... object not found")
        );
        assert_eq!(
            (
                clean_body(&b"<a".repeat(32_000)).len(),
                clean_body("汉".repeat(1500).as_bytes()).chars().count(),
                clean_body(&[b'\xff'; 1030]).chars().count()
            ),
            (1024, 1024, 1024)
        );
        let ps: &[&[u8]] = &[
            b"ok ",
            b"\n\t\x00",
            b"<div>",
            b"<!-- c -->",
            b"<u ",
            b"\xff",
            "汉".as_bytes(),
            b"Http://a/f?k=S ",
            b"\"https://a/x y?t=S\" ",
        ];
        let sp = [
            ("770004", "7<b>70004</b>"),
            ("访问上限", "访问<i>上限</i>"),
            ("违规内容", "违规<span>内容</span>"),
            (NOT_FOUND_MARKER, "object\n<b>not found</b>"),
        ];
        for c in 0..300 {
            let (mut buf, mut exp) = (Vec::new(), Vec::new());
            for _ in 0..=r(40) {
                buf.extend(ps[r(ps.len())]);
            }
            if r(4) == 0 {
                buf.resize(buf.len() + 1100 + r(400), b'a');
            }
            for (m, raw) in sp {
                if r(4) == 0 {
                    buf.push(b' ');
                    buf.extend(raw.bytes());
                    exp.push(m);
                }
            }
            let out = clean_body(&buf);
            assert!(
                out.split(" ... ").next().unwrap().chars().count() <= 1024
                    && !out.chars().any(char::is_control)
                    && !out.contains("  ")
                    && !out.contains('S')
                    && scheme_pos(&out).is_none()
                    && exp.iter().all(|m| out.contains(m)),
                "c{c}: {out:?}"
            );
        }
    }
}
