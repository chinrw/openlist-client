//! Failures and how callers and the retry loop classify them.

use crate::admission::RequestClass;

/// Everything a request can fail with. `Display` never includes response bodies.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{path} does not exist on OpenList")] NotFound { path: String },
    #[error("OpenList answered code {code} for {path}")] Api { code: i64, path: String, message: String },
    #[error("HTTP {status} for {path}")] Http { status: u16, path: String, body: String },
    #[error("request for {path} failed: {message}")] Transport { path: String, message: String, retryable: bool },
    #[error("OpenList login failed (code {code})")] Login { code: i64, message: String },
    #[error("OpenList is throttling requests beyond the wait budget")] RateLimited,
    #[error("too many link requests are waiting for OpenList")] Busy,
    #[error("listing of {path} is incomplete: got {got} of {total} entries")] Incomplete { path: String, got: usize, total: u64 },
    #[error("unexpected response for {path}: {message}")] Protocol { path: String, message: String },
    #[error("invalid OpenList path {path:?}")] InvalidPath { path: String },
}

/// The three outcomes a storage layer must tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum ErrorKind { NotFound, Unavailable, Upstream }

const THROTTLE_MARKERS: &[&str] = &["770004", "访问上限", "访问频繁"];
const PERMANENT_MARKERS: &[&str] = &["违规内容"];
pub(crate) const NOT_FOUND_MARKER: &str = "object not found";
const ALL_MARKERS: [&str; 5] = ["770004", "访问上限", "访问频繁", "违规内容", NOT_FOUND_MARKER];
const ERROR_BODY_LIMIT: usize = 64 * 1024;
const MAX_BODY_CHARS: usize = 1024;
const WIN: usize = 256;

fn has_marker(text: &str, markers: &[&str]) -> bool { markers.iter().any(|m| text.contains(m)) }

impl Error {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::NotFound { .. } => ErrorKind::NotFound,
            Self::InvalidPath { .. } => ErrorKind::Upstream,
            Self::Api { code, message, .. } if (*code == 401 || *code >= 500) && !has_marker(message, PERMANENT_MARKERS) => ErrorKind::Unavailable,
            Self::Api { .. } => ErrorKind::Upstream,
            Self::Http { body, .. } if has_marker(body, PERMANENT_MARKERS) => ErrorKind::Upstream,
            _ => ErrorKind::Unavailable,
        }
    }

    pub(crate) fn signals_throttle(&self, class: RequestClass) -> bool {
        let link = class == RequestClass::Link;
        match self {
            Self::Api { code, message, .. } => has_marker(message, THROTTLE_MARKERS) || (link && *code == 500 && self.is_retryable()),
            Self::Http { status, body, .. } => has_marker(body, THROTTLE_MARKERS) || (link && *status >= 500 && self.is_retryable()),
            _ => false,
        }
    }

    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api { code, message, .. } => *code == 500 && !has_marker(message, PERMANENT_MARKERS) && !message.contains(NOT_FOUND_MARKER),
            Self::Http { status, body, .. } => matches!(status, 408 | 429 | 500 | 502..=504 | 506..=599) && !has_marker(body, PERMANENT_MARKERS) && !body.contains(NOT_FOUND_MARKER),
            Self::Transport { retryable, .. } => *retryable,
            _ => false,
        }
    }

    pub fn is_blocked(&self) -> bool { matches!(self, Self::Api { message: s, .. } | Self::Http { body: s, .. } if has_marker(s, PERMANENT_MARKERS)) }
    pub(crate) fn is_auth_expired(&self) -> bool { matches!(self, Self::Api { code: 401, .. }) }
    pub(crate) fn protocol(path: &str, message: impl Into<String>) -> Self { Self::Protocol { path: path.to_owned(), message: message.into() } }

    pub(crate) fn transport(path: &str, error: reqwest::Error) -> Self {
        let retryable = error.is_timeout() || error.is_connect() || error.is_body() || error.is_decode() || error.is_request();
        let error = error.without_url();
        let (mut message, mut src) = (error.to_string(), std::error::Error::source(&error));
        while let Some(c) = src { message.push_str(": "); message.push_str(&c.to_string()); src = c.source(); }
        Self::Transport { path: path.to_owned(), message, retryable }
    }
}

pub(crate) async fn error_prefix(response: &mut reqwest::Response) -> Vec<u8> {
    let cap = response.content_length().map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX).min(ERROR_BODY_LIMIT));
    let mut prefix = Vec::with_capacity(cap);
    while prefix.len() < ERROR_BODY_LIMIT {
        let Ok(Some(c)) = response.chunk().await else { break };
        prefix.extend_from_slice(&c[..c.len().min(ERROR_BODY_LIMIT - prefix.len())]);
    }
    prefix
}

/// Streaming single-pass body normalizer: strips closed HTML tags/comments, collapses
/// whitespace/controls, caps at 1024 chars, redacts URLs, and preserves all markers.
pub(crate) fn clean_body(bytes: &[u8]) -> String {
    let mut s = CleanSink { prefix: String::with_capacity(bytes.len().min(MAX_BODY_CHARS)), chars: 0, truncated: false, pending_space: false, win: [0; WIN], win_len: 0, found: 0 };
    let (mut i, mut maybe_gt, mut maybe_cmt) = (0, true, true);
    while i < bytes.len() {
        let next = bytes[i..].iter().position(|&b| b == b'<').map_or(bytes.len(), |p| i + p);
        if next > i { s.push_raw(&bytes[i..next]); }
        if next == bytes.len() { break; }
        let after = &bytes[next + 1..];
        if maybe_gt {
            if let Some(cmt) = after.strip_prefix(b"!--") {
                if maybe_cmt {
                    if let Some(end) = cmt.windows(3).position(|w| w == b"-->") { i = next + 7 + end; continue; }
                    maybe_cmt = false;
                }
            } else if after.first().is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?')) {
                match after.iter().position(|&b| matches!(b, b'>' | b'<')) {
                    Some(pos) if after[pos] == b'>' => { i = next + 2 + pos; continue; }
                    None => maybe_gt = false,
                    Some(_) => {}
                }
            }
        }
        s.emit("<", 1); i = next + 1;
    }
    s.scan_win();
    if s.prefix.ends_with(' ') { s.prefix.pop(); }
    let has_url = has_url_scheme(&s.prefix);
    if !s.truncated && !has_url { return s.prefix; }
    let mut out = if has_url { redact_urls(&s.prefix) } else { s.prefix };
    for (bit, m) in ALL_MARKERS.iter().enumerate() { if (s.found & (1 << bit)) != 0 && !out.contains(m) { out.push_str(" ... "); out.push_str(m); } }
    out
}

struct CleanSink { prefix: String, chars: usize, truncated: bool, pending_space: bool, win: [u8; WIN], win_len: usize, found: u8 }

impl CleanSink {
    fn push_raw(&mut self, bytes: &[u8]) {
        for chunk in bytes.utf8_chunks() {
            let (s, b, mut i) = (chunk.valid(), chunk.valid().as_bytes(), 0);
            while i < b.len() {
                let start = i;
                while i < b.len() && b[i] > b' ' && b[i] < 0x7F { i += 1; }
                if i > start { self.emit(&s[start..i], i - start); continue; }
                if b[i] <= b' ' || b[i] == 0x7F { self.pending_space |= self.chars > 0; i += 1; continue; }
                let ch = s[i..].chars().next().unwrap();
                let end = i + ch.len_utf8();
                if ch.is_whitespace() || ch.is_control() { self.pending_space |= self.chars > 0; } else { self.emit(&s[i..end], 1); }
                i = end;
            }
            if !chunk.invalid().is_empty() { self.emit("\u{FFFD}", 1); }
        }
    }

    fn emit(&mut self, s: &str, count: usize) {
        for (part, n) in [(if self.pending_space { " " } else { "" }, 1), (s, count)] {
            if part.is_empty() { continue; }
            self.pending_space = false;
            let mut data = part.as_bytes();
            while !data.is_empty() && self.found != 0b1_1111 {
                let take = data.len().min(WIN - self.win_len);
                self.win[self.win_len..self.win_len + take].copy_from_slice(&data[..take]);
                self.win_len += take; data = &data[take..];
                if self.win_len == WIN { self.scan_win(); self.win.copy_within(WIN - 15.., 0); self.win_len = 15; }
            }
            if self.chars >= MAX_BODY_CHARS { self.truncated = true; continue; }
            let rem = MAX_BODY_CHARS - self.chars;
            if n <= rem { self.prefix.push_str(part); self.chars += n; } else { self.prefix.push_str(&part[..rem]); self.chars = MAX_BODY_CHARS; self.truncated = true; }
        }
    }

    fn scan_win(&mut self) {
        let hay = &self.win[..self.win_len];
        for (i, _) in hay.iter().enumerate().filter(|&(_, &b)| matches!(b, b'7' | b'o' | 0xE8)) {
            for (bit, m) in ALL_MARKERS.iter().enumerate() { if hay[i..].starts_with(m.as_bytes()) { self.found |= 1 << bit; } }
        }
    }
}

fn has_url_scheme(s: &str) -> bool {
    let (b, mut i) = (s.as_bytes(), 0);
    while let Some(p) = s[i..].find("://") {
        let e = i + p;
        if (e >= 4 && b[e - 4..e].eq_ignore_ascii_case(b"http")) || (e >= 5 && b[e - 5..e].eq_ignore_ascii_case(b"https")) { return true; }
        i = e + 3;
    }
    false
}

fn redact_urls(prefix: &str) -> String {
    let (mut out, mut seen_url, mut quote) = (String::with_capacity(prefix.len()), false, None);
    for word in prefix.split(' ') {
        if let Some(q) = quote { if word.as_bytes().ends_with(&[q]) { quote = None; } continue; }
        let b = word.as_bytes();
        let token = if has_url_scheme(word) {
            seen_url = true;
            if matches!(b.first(), Some(b'"' | b'\'')) && b.last() != b.first() { quote = b.first().copied(); }
            "<url>"
        } else if seen_url && b.iter().enumerate().any(|(j, &c)| matches!(c, b'?' | b'#' | b'=') && j + 1 < b.len()) {
            if out.ends_with("<url>") || word.chars().count() < 5 { continue; }
            "<url>"
        } else { word };
        if !out.is_empty() { out.push(' '); } out.push_str(token);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn next(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[test]
    fn error_classification_algebra() {
        let msgs = ["", "ok", "770004", "访问上限", "访问频繁", "违规内容", "object not found", "770004 违规内容", "object not found 770004"];
        let classes = [RequestClass::List, RequestClass::Link, RequestClass::Mutate, RequestClass::Control];
        for &m in &msgs {
            let (perm, nf, th) = (m.contains("违规内容"), m.contains(NOT_FOUND_MARKER), THROTTLE_MARKERS.iter().any(|k| m.contains(k)));
            for code in [200, 400, 401, 403, 404, 429, 500, 502] {
                let e = Error::Api { code, path: "/a".into(), message: format!("{m} CANARY") };
                assert!(!e.to_string().contains("CANARY") && e.is_blocked() == perm && e.is_retryable() == (code == 500 && !perm && !nf));
                assert_eq!(e.kind(), if (code == 401 || code >= 500) && !perm { ErrorKind::Unavailable } else { ErrorKind::Upstream });
                assert!(!e.is_blocked() || (!e.is_retryable() && e.kind() == ErrorKind::Upstream));
                for c in classes { assert_eq!(e.signals_throttle(c), th || (c == RequestClass::Link && code == 500 && e.is_retryable())); }
            }
            for status in [200, 301, 400, 403, 404, 408, 429, 500, 501, 502, 504, 505, 506, 520] {
                let e = Error::Http { status, path: "/a".into(), body: format!("{m} CANARY") };
                assert!(!e.to_string().contains("CANARY") && e.is_blocked() == perm);
                assert_eq!(e.is_retryable(), matches!(status, 408 | 429 | 500 | 502..=504 | 506..=599) && !perm && !nf);
                assert_eq!(e.kind(), if perm { ErrorKind::Upstream } else { ErrorKind::Unavailable });
                assert!(!e.is_blocked() || (!e.is_retryable() && e.kind() == ErrorKind::Upstream));
                for c in classes { assert_eq!(e.signals_throttle(c), th || (c == RequestClass::Link && status >= 500 && e.is_retryable())); }
            }
        }
        for e in [Error::NotFound { path: "/a".into() }, Error::Transport { path: "/a".into(), message: "x".into(), retryable: true },
            Error::Transport { path: "/a".into(), message: "x".into(), retryable: false }, Error::Login { code: 401, message: "CANARY".into() },
            Error::RateLimited, Error::Busy, Error::Incomplete { path: "/a".into(), got: 1, total: 2 },
            Error::Protocol { path: "/a".into(), message: "x".into() }, Error::InvalidPath { path: "/a".into() }] {
            assert!(!e.to_string().contains("CANARY") && !e.is_blocked() && (e.kind() == ErrorKind::NotFound) == matches!(e, Error::NotFound { .. }));
        }
    }

    #[test]
    fn clean_body_fuzz_and_invariants() {
        for (raw, want) in [
            (&b"  a \n\t b\x1b[2K  "[..], "a b [2K"), (b"<!DOCTYPE html><p>object <b>not\nfound</b></p>", "object not found"),
            ("a<b: 违规内容".as_bytes(), "a<b: 违规内容"), (b"a<b: 770004 <p>ok</p>", "a<b: 770004 ok"),
            (b"<!-- cut off 770004", "<!-- cut off 770004"), (b"<!-- hi <b> -->ok", "ok"),
            ("访问<!-- x -->频繁".as_bytes(), "访问频繁"),
            (b"failed: HTTPS://cdn.example/f?sig=secret gone", "failed: <url> gone"),
            (b"failed: HTTPS://cdn.example/770004", "failed: <url> ... 770004"),
        ] { assert_eq!(clean_body(raw), want); }
        let spaced = clean_body(b"err https://cdn.example/my file?sig=CANARY_SEC gone");
        assert!(!spaced.contains("CANARY_SEC") && !has_url_scheme(&spaced), "{spaced:?}");
        assert_eq!((clean_body(&b"<a".repeat(32_000)).len(), clean_body(&b"<!--".repeat(16_000)).len()), (1024, 1024));
        let mut late = vec![b'x'; 60_000]; late.extend_from_slice("<p>违规<i>内容</i></p>".as_bytes());
        assert!(clean_body(&late).ends_with("... 违规内容") && clean_body("汉".repeat(1500).as_bytes()).chars().count() == 1024);

        let mut seed = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5EED_0F11_5700_0001);
        let pieces: &[&[u8]] = &[
            b"ok ", b"\n\t\x00\x1b\x7f", b"<div class='x'>", b"</div>", b"<!-- c -->", b"<unclosed ", b"5 < 10 ",
            b"\xff\xfe", b"\xe4\xb8", "\u{00a0}\u{0085}汉字".as_bytes(), b"Http://a.test/f?k=CANARY_SEC ",
            b"HTTPS://a.test/my file?sig=CANARY_SEC ", b"\"https://a.test/my file?t=CANARY_SEC\" ", b"foo ",
        ];
        let splits: &[(&str, &[u8])] = &[
            ("770004", b"770<b>004</b>"), ("访问上限", "访问<i>上限</i>".as_bytes()),
            ("访问频繁", "访问<em>频繁</em>".as_bytes()), ("违规内容", "违规<span>内容</span>".as_bytes()),
            (NOT_FOUND_MARKER, b"object\n <b>not\tfound</b>"),
        ];
        for case in 0..300 {
            let (mut buf, mut expected) = (Vec::new(), Vec::new());
            for _ in 0..=next(&mut seed) % 40 { buf.extend_from_slice(pieces[(next(&mut seed) as usize) % pieces.len()]); }
            if next(&mut seed).is_multiple_of(4) { buf.resize(buf.len() + 1100 + (next(&mut seed) as usize) % 400, b'a'); }
            if next(&mut seed).is_multiple_of(5) { buf.extend_from_slice(b" <!-- unclosed "); }
            for &(m, raw) in splits {
                if next(&mut seed).is_multiple_of(4) { buf.push(b' '); buf.extend_from_slice(raw); expected.push(m); }
            }
            let out = clean_body(&buf);
            assert!(!out.chars().any(char::is_control) && !out.starts_with(' ') && !out.ends_with(' ') && !out.contains("  "), "case {case}: {out:?}");
            assert!(!has_url_scheme(&out) && !out.contains("CANARY_SEC") && out.chars().count() <= MAX_BODY_CHARS + 64, "case {case}: {out:?}");
            for m in expected { assert!(out.contains(m), "case {case}: missing {m:?} in {out:?}"); }
        }
    }
}
