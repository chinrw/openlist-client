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
const MARKERS: [&str; 5] = [
    "770004",
    "访问上限",
    "访问频繁",
    "违规内容",
    NOT_FOUND_MARKER,
];
const INTEREST: [bool; 256] = {
    let mut t = [false; 256];
    (
        t[b'<' as usize],
        t[b'7' as usize],
        t[b'o' as usize],
        t[0xE8],
    ) = (true, true, true, true);
    t
};

impl Error {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::NotFound { .. } => ErrorKind::NotFound,
            Self::Api { code, .. } if (*code == 401 || *code >= 500) && !self.is_blocked() => {
                ErrorKind::Unavailable
            }
            Self::Api { .. } | Self::InvalidPath { .. } => ErrorKind::Upstream,
            Self::Http { .. } if self.is_blocked() => ErrorKind::Upstream,
            _ => ErrorKind::Unavailable,
        }
    }
    pub(crate) fn signals_throttle(&self, class: RequestClass) -> bool {
        let (link, th) = (class == RequestClass::Link, |s: &str| {
            MARKERS[..3].iter().any(|m| s.contains(m))
        });
        match self {
            Self::Api {
                code, message: s, ..
            } => th(s) || (link && *code == 500 && self.is_retryable()),
            Self::Http {
                status, body: s, ..
            } => th(s) || (link && *status >= 500 && self.is_retryable()),
            _ => false,
        }
    }
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api {
                code: 500,
                message: s,
                ..
            }
            | Self::Http {
                status: 408 | 429 | 500 | 502..=504 | 506..=599,
                body: s,
                ..
            } => !self.is_blocked() && !s.contains(NOT_FOUND_MARKER),
            Self::Transport { retryable, .. } => *retryable,
            _ => false,
        }
    }
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Api { message: s, .. } | Self::Http { body: s, .. } if s.contains(MARKERS[3]))
    }
    pub(crate) fn is_auth_expired(&self) -> bool {
        matches!(self, Self::Api { code: 401, .. })
    }
    pub(crate) fn protocol(path: &str, msg: impl Into<String>) -> Self {
        Self::Protocol {
            path: path.into(),
            message: msg.into(),
        }
    }
    pub(crate) fn transport(path: &str, err: reqwest::Error) -> Self {
        let retryable = err.is_timeout()
            || err.is_connect()
            || err.is_body()
            || err.is_decode()
            || err.is_request();
        let err = err.without_url();
        let (mut message, mut src) = (err.to_string(), std::error::Error::source(&err));
        while let Some(c) = src {
            let _ = write!(message, ": {c}");
            src = c.source();
        }
        Self::Transport {
            path: path.into(),
            message,
            retryable,
        }
    }
}
pub(crate) async fn error_prefix(resp: &mut reqwest::Response) -> Vec<u8> {
    let mut buf = Vec::with_capacity(resp.content_length().map_or(0, |n| n.min(65_536) as usize));
    while buf.len() < 65_536
        && let Ok(Some(c)) = resp.chunk().await
    {
        buf.extend_from_slice(&c[..c.len().min(65_536 - buf.len())]);
    }
    buf
}
/// Strips HTML tags/comments, collapses whitespace/controls, caps at 1024 chars,
/// fast-scans any tail for the 5 markers, and redacts URLs.
pub(crate) fn clean_body(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(1024));
    let (mut i, mut chars, mut sp, mut trunc) = (0, 0, false, false);
    let (mut ng, mut nc) = (usize::MAX, usize::MAX);
    while i < bytes.len() {
        let start = i;
        let Some(ch) = next_ch(bytes, &mut i, &mut ng, &mut nc) else {
            break;
        };
        if ch.is_whitespace() || ch.is_control() {
            sp |= chars > 0;
        } else if chars + usize::from(sp) >= 1024 {
            (i, trunc) = (start, true);
            break;
        } else {
            if sp {
                out.push(' ');
            }
            out.push(ch);
            (chars, sp) = (chars + 1 + usize::from(sp), false);
        }
    }
    let mut found = 0u8;
    if trunc {
        let (mut seam, keep) = ([0u8; 32], out.len().min(15));
        seam[..keep].copy_from_slice(&out.as_bytes()[out.len() - keep..]);
        let n = keep + collect(bytes, i, sp, &mut ng, &mut nc, &mut seam[keep..]);
        mark(&seam[..n], false, &mut found);
        let mut buf = [0u8; 16];
        while i < bytes.len() && found != 31 {
            while i < bytes.len() && !INTEREST[bytes[i] as usize] {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let c = bytes[i];
            if c == b'<' {
                i = skip_tag(bytes, i, &mut ng, &mut nc).unwrap_or(i + 1);
                continue;
            }
            if matches!(
                (c, bytes.get(i + 1).copied()),
                (b'7', Some(b'7'))
                    | (b'o', Some(b'b'))
                    | (0xE8, Some(0xAE | 0xBF))
                    | (_, Some(b'<'))
            ) {
                let n = collect(bytes, i, false, &mut ng, &mut nc, &mut buf);
                mark(&buf[..n], true, &mut found);
            }
            i += 1;
        }
    }
    let has_url = scheme_pos(&out).is_some();
    if !trunc && !has_url {
        return out;
    }
    mark(out.as_bytes(), false, &mut found);
    let mut res = if has_url { redact_urls(&out) } else { out };
    for (bit, m) in MARKERS.iter().enumerate() {
        if found & (1 << bit) != 0 && !res.contains(m) {
            let _ = write!(res, " ... {m}");
        }
    }
    res
}
fn mark(hay: &[u8], start: bool, found: &mut u8) {
    for (bit, m) in MARKERS.iter().enumerate() {
        let mb = m.as_bytes();
        if if start {
            hay.starts_with(mb)
        } else {
            hay.windows(mb.len()).any(|w| w == mb)
        } {
            *found |= 1 << bit;
        }
    }
}
fn next_ch(b: &[u8], i: &mut usize, ng: &mut usize, nc: &mut usize) -> Option<char> {
    while *i < b.len()
        && b[*i] == b'<'
        && let Some(e) = skip_tag(b, *i, ng, nc)
    {
        *i = e;
    }
    let c = *b.get(*i)?;
    if c < 0x80 {
        *i += 1;
        return Some(c as char);
    }
    let u = b[*i..b.len().min(*i + 4)].utf8_chunks().next()?;
    let (ch, step) = u
        .valid()
        .chars()
        .next()
        .map_or(('\u{FFFD}', u.invalid().len()), |c| (c, c.len_utf8()));
    *i += step;
    Some(ch)
}
fn collect(
    b: &[u8],
    mut i: usize,
    mut sp: bool,
    ng: &mut usize,
    nc: &mut usize,
    dst: &mut [u8],
) -> usize {
    let (mut n, mut tmp) = (0, [0u8; 4]);
    while n < dst.len()
        && let Some(ch) = next_ch(b, &mut i, ng, nc)
    {
        if ch.is_whitespace() || ch.is_control() {
            sp = true;
            continue;
        }
        if sp {
            (dst[n], n, sp) = (b' ', n + 1, false);
        }
        let s = ch.encode_utf8(&mut tmp).as_bytes();
        let take = s.len().min(dst.len() - n);
        dst[n..n + take].copy_from_slice(&s[..take]);
        n += take;
    }
    n
}
fn skip_tag(b: &[u8], i: usize, ng: &mut usize, nc: &mut usize) -> Option<usize> {
    if i >= *ng {
        return None;
    }
    let a = &b[i + 1..];
    if let Some(c) = a.strip_prefix(b"!--") {
        if i < *nc {
            return c
                .windows(3)
                .position(|w| w == b"-->")
                .map(|e| i + 7 + e)
                .or_else(|| {
                    *nc = i;
                    None
                });
        }
    } else if a
        .first()
        .is_some_and(|x| x.is_ascii_alphabetic() || matches!(x, b'/' | b'!' | b'?'))
    {
        match a.iter().position(|&x| matches!(x, b'>' | b'<')) {
            Some(p) if a[p] == b'>' => return Some(i + 2 + p),
            None => *ng = i,
            _ => {}
        }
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
fn redact_urls(prefix: &str) -> String {
    let (mut out, mut in_url, mut quote) = (String::with_capacity(prefix.len()), false, None);
    for w in prefix.split(' ') {
        let b = w.as_bytes();
        if let Some(q) = quote {
            if b.contains(&q) {
                quote = None;
            }
            continue;
        }
        let tok = if let Some(p) = scheme_pos(w) {
            in_url = true;
            if p > 0 && matches!(b[p - 1], b'"' | b'\'') && !b[p..].contains(&b[p - 1]) {
                quote = Some(b[p - 1]);
            }
            "<url>"
        } else if in_url
            && b.iter()
                .enumerate()
                .any(|(j, &c)| matches!(c, b'?' | b'#' | b'&') && j + 1 < b.len())
        {
            continue;
        } else {
            in_url = false;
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
    fn r(s: &mut u64, n: usize) -> usize {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        (((z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB)) >> 31) as usize % n
    }
    #[test]
    fn error_classification_algebra() {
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
            "访问频繁",
            "违规内容",
            NOT_FOUND_MARKER,
            "770004 违规内容",
        ] {
            let (p, nf, th) = (
                m.contains(MARKERS[3]),
                m.contains(NOT_FOUND_MARKER),
                MARKERS[..3].iter().any(|k| m.contains(k)),
            );
            let msg = format!("{m} CANARY");
            for code in [200, 400, 401, 403, 404, 429, 500, 502] {
                let (e, ret) = (
                    Error::Api {
                        code,
                        path: "/a".into(),
                        message: msg.clone(),
                    },
                    code == 500 && !p && !nf,
                );
                let k = if (code == 401 || code >= 500) && !p {
                    ErrorKind::Unavailable
                } else {
                    ErrorKind::Upstream
                };
                assert!(
                    !e.to_string().contains("CANARY")
                        && e.is_blocked() == p
                        && e.is_retryable() == ret
                        && e.kind() == k
                );
                assert!(cs.iter().all(|&c| e.signals_throttle(c)
                    == (th || (c == RequestClass::Link && code == 500 && ret))));
            }
            for status in [
                200, 301, 400, 403, 404, 408, 429, 500, 501, 502, 504, 505, 506, 520,
            ] {
                let (e, ret) = (
                    Error::Http {
                        status,
                        path: "/a".into(),
                        body: msg.clone(),
                    },
                    matches!(status, 408 | 429 | 500 | 502..=504 | 506..=599) && !p && !nf,
                );
                assert!(
                    !e.to_string().contains("CANARY")
                        && e.is_blocked() == p
                        && e.is_retryable() == ret
                        && e.kind()
                            == if p {
                                ErrorKind::Upstream
                            } else {
                                ErrorKind::Unavailable
                            }
                );
                assert!(cs.iter().all(|&c| e.signals_throttle(c)
                    == (th || (c == RequestClass::Link && status >= 500 && ret))));
            }
        }
        assert!(Error::NotFound { path: "/a".into() }.kind() == ErrorKind::NotFound);
        assert!(Error::InvalidPath { path: "/a".into() }.kind() == ErrorKind::Upstream);
        assert!(
            !Error::Login {
                code: 401,
                message: "CANARY".into()
            }
            .to_string()
            .contains("CANARY")
        );
    }
    #[test]
    fn clean_body_fuzz_and_invariants() {
        for (raw, want) in [
            (&b"  a \n\t b\x1b[2K  "[..], "a b [2K"),
            (
                b"<!DOCTYPE html><p>object <b>not\nfound</b></p>",
                "object not found",
            ),
            ("a<b: 违规内容".as_bytes(), "a<b: 违规内容"),
            (b"<!-- cut off 770004", "<!-- cut off 770004"),
            (b"<!-- hi <b> -->ok", "ok"),
            (
                b"failed: HTTPS://cdn.example/770004",
                "failed: <url> ... 770004",
            ),
            (
                br#"{"url": "https://cdn.example/f?sig=1", "error": "forbidden"}"#,
                r#"{"url": <url> "error": "forbidden"}"#,
            ),
            (b"'https://cdn.example/f'. next", "<url> next"),
            (b"url=\"https://cdn.example/my secret\" ok", "<url> ok"),
            (
                b"GET https://cdn.example/f failed: status=403 a=1",
                "GET <url> failed: status=403 a=1",
            ),
        ] {
            assert_eq!(clean_body(raw), want);
        }
        let sp = clean_body(b"err https://cdn.example/my file?sig=CANARY_SEC gone");
        assert!(!sp.contains("CANARY_SEC") && scheme_pos(&sp).is_none());
        assert_eq!(
            (
                clean_body(&b"<a".repeat(32_000)).len(),
                clean_body(&b"<!--".repeat(16_000)).len()
            ),
            (1024, 1024)
        );
        let mut late = b"<div>pad text</div>".repeat(3000);
        late.extend("<p>违规<i>内容</i> o<b>bject\n\u{00a0}not found</b></p>".bytes());
        assert!(
            clean_body(&late).contains("违规内容") && clean_body(&late).contains(NOT_FOUND_MARKER)
        );
        assert!(
            clean_body(format!("{}object not found", "a".repeat(1020)).as_bytes())
                .ends_with("... object not found")
        );
        assert_eq!(
            (
                clean_body("汉".repeat(1500).as_bytes()).chars().count(),
                clean_body(&[b'\xff'; 1030]).chars().count()
            ),
            (1024, 1024)
        );
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_0F11_5700_0001);
        let pieces: &[&[u8]] = &[
            b"ok ",
            b"\n\t\x00\x1b",
            b"<div>",
            b"</div>",
            b"<!-- c -->",
            b"<un ",
            b"\xff",
            "汉".as_bytes(),
            b"Http://a/f?k=CANARY ",
            b"\"https://a/x y?t=CANARY\" ",
        ];
        let splits = [
            ("770004", "7<b>70004</b>"),
            ("访问上限", "访问<i>上限</i>"),
            ("违规内容", "违规<span>内容</span>"),
            (NOT_FOUND_MARKER, "object\n <b>not\tfound</b>"),
        ];
        for case in 0..300 {
            let (mut buf, mut exp) = (Vec::new(), Vec::new());
            for _ in 0..=r(&mut s, 40) {
                buf.extend(pieces[r(&mut s, pieces.len())]);
            }
            if r(&mut s, 4) == 0 {
                buf.resize(buf.len() + 1100 + r(&mut s, 400), b'a');
            }
            for (m, raw) in splits {
                if r(&mut s, 4) == 0 {
                    buf.push(b' ');
                    buf.extend(raw.bytes());
                    exp.push(m);
                }
            }
            let out = clean_body(&buf);
            assert!(
                out.split(" ... ").next().unwrap().chars().count() <= 1024
                    && !out.chars().any(char::is_control)
                    && !out.starts_with(' ')
                    && !out.ends_with(' ')
                    && !out.contains("  "),
                "c{case}"
            );
            assert!(
                scheme_pos(&out).is_none()
                    && !out.contains("CANARY")
                    && exp.iter().all(|m| out.contains(m)),
                "c{case}: {out:?}"
            );
        }
    }
}
