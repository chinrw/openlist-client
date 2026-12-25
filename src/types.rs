//! Public response types and the wire shapes they are parsed from.

use std::{borrow::Cow, cmp::Ordering, collections::BTreeMap, time::{Duration, Instant, SystemTime}};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use crate::Error;

#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String, pub is_dir: bool, pub size: u64,
    pub modified: Option<SystemTime>, pub sign: String, pub hashes: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq)] pub struct Listing { pub path: String, pub entries: Vec<Entry>, pub provider: String, pub fetched_at: Instant }
#[derive(Clone)] pub struct Link { pub url: Url, pub headers: HeaderMap, pub expires_at: Option<Instant> }
#[derive(Clone)] pub struct FileInfo { pub entry: Entry, pub raw_url: String }
#[derive(Debug, Clone, PartialEq, Eq)] pub struct WalkEntry { pub path: String, pub entry: Entry }
#[derive(Debug, Default)] pub struct PartialWalk { pub entries: Vec<WalkEntry>, pub failed: Vec<(String, Error)>, pub ambiguous: Vec<String> }
impl PartialWalk { pub fn is_complete(&self) -> bool { self.failed.is_empty() && self.ambiguous.is_empty() } }

impl Listing {
    pub fn find(&self, name: &str) -> Option<&Entry> { self.entries.iter().find(|e| e.name == name) }

    /// Order-independent SHA-256 digest of every entry's `(name, is_dir, size, modified)`.
    pub fn digest(&self) -> ListingDigest {
        let (mut hasher, mut buf, mut len) = (Sha256::new(), [0u8; 4096], 0usize);
        let mut push = |b: &[u8]| {
            if len + b.len() > buf.len() { hasher.update(&buf[..len]); len = 0; if b.len() > buf.len() { hasher.update(b); return; } }
            buf[len..len + b.len()].copy_from_slice(b); len += b.len();
        };
        push(b"openlist-listing-v1\0");
        let mut feed = |e: &Entry| {
            let nanos = e.modified.map(|t| t.duration_since(SystemTime::UNIX_EPOCH).map_or_else(|e| -(e.duration().as_nanos() as i128), |d| d.as_nanos() as i128));
            let mut t = [0u8; 26];
            t[0] = u8::from(e.is_dir); t[1..9].copy_from_slice(&e.size.to_le_bytes());
            t[9] = u8::from(nanos.is_some()); t[10..26].copy_from_slice(&nanos.unwrap_or(0).to_le_bytes());
            push(&(e.name.len() as u64).to_le_bytes()); push(e.name.as_bytes()); push(&t);
        };
        let cmp = |a: &Entry, b: &Entry| -> Ordering {
            a.name.as_bytes().cmp(b.name.as_bytes()).then_with(|| a.is_dir.cmp(&b.is_dir)).then_with(|| a.size.cmp(&b.size)).then_with(|| a.modified.cmp(&b.modified))
        };
        if self.entries.is_sorted_by(|a, b| cmp(a, b).is_le()) { self.entries.iter().for_each(&mut feed); }
        else { let mut v: Vec<&Entry> = self.entries.iter().collect(); v.sort_unstable_by(|a, b| cmp(a, b)); v.into_iter().for_each(&mut feed); }
        if len > 0 { hasher.update(&buf[..len]); }
        ListingDigest(hasher.finalize().into())
    }
}

const HEX_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0xff; 256], 0);
    while i < 10 { t[(b'0' + i) as usize] = i; i += 1; }
    while i < 16 { t[(b'a' + i - 10) as usize] = i; t[(b'A' + i - 10) as usize] = i; i += 1; }
    t
};

/// See [`Listing::digest`]. Its text form is lowercase hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] pub struct ListingDigest([u8; 32]);

impl ListingDigest {
    pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    pub fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    pub fn from_hex(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 64 { return None; }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let (hi, lo) = (HEX_LUT[b[2 * i] as usize], HEX_LUT[b[2 * i + 1] as usize]);
            if (hi | lo) >= 16 { return None; } else { *slot = (hi << 4) | lo; }
        }
        Some(Self(out))
    }
}

impl std::fmt::Display for ListingDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, &b) in self.0.iter().enumerate() { buf[2 * i] = HEX[(b >> 4) as usize]; buf[2 * i + 1] = HEX[(b & 0x0f) as usize]; }
        f.write_str(std::str::from_utf8(&buf).expect("ascii hex"))
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Entry").field("name", &self.name).field("is_dir", &self.is_dir).field("size", &self.size).field("modified", &self.modified).field("signed", &!self.sign.is_empty()).field("hashes", &self.hashes).finish() }
}
impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Link").field("url", &redact_url(self.url.as_str()).as_ref()).field("headers", &self.headers.keys().collect::<Vec<_>>()).field("expires_at", &self.expires_at).finish() }
}
impl std::fmt::Debug for FileInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("FileInfo").field("entry", &self.entry).field("raw_url", &redact_url(&self.raw_url).as_ref()).finish() }
}

pub(crate) fn redact_url(url: &str) -> Cow<'_, str> {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    let Some(after) = base.find("://").map(|i| i + 3) else { return Cow::Borrowed(base); };
    let auth_end = base[after..].find('/').map_or(base.len(), |i| after + i);
    let Some(at) = base[after..auth_end].rfind('@') else { return Cow::Borrowed(base); };
    let mut out = String::with_capacity(base.len() - at - 1);
    out.push_str(&base[..after]); out.push_str(&base[after + at + 1..]);
    Cow::Owned(out)
}

#[derive(Deserialize)] pub(crate) struct Envelope<T> { pub code: i64, #[serde(default)] pub message: String, pub data: Option<T> }
#[derive(Serialize)] pub(crate) struct ListRequest<'a> { pub path: &'a str, pub password: &'a str, pub page: u32, pub per_page: u32, pub refresh: bool }
#[derive(Serialize)] pub(crate) struct PathRequest<'a> { pub path: &'a str, pub password: &'a str }
#[derive(Serialize)] pub(crate) struct RemoveRequest<'a> { pub dir: &'a str, pub names: &'a [String] }
#[derive(Serialize)] pub(crate) struct LoginRequest<'a> { pub username: &'a str, pub password: &'a str }
#[derive(Deserialize)] pub(crate) struct LoginData { pub token: String }
#[derive(Deserialize)] pub(crate) struct WireListing { pub content: Option<Vec<WireEntry>>, pub total: u64, #[serde(default)] pub provider: String }

fn ok_time() -> Result<Option<SystemTime>, ()> { Ok(None) }
fn de_time<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Result<Option<SystemTime>, ()>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Result<Option<SystemTime>, ()>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("RFC 3339 or null") }
        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> { Ok(parse_time(v)) }
        fn visit_none<E>(self) -> Result<Self::Value, E> { Ok(Ok(None)) }
        fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { d.deserialize_str(self) }
    }
    d.deserialize_option(V)
}

#[derive(Deserialize)] pub(crate) struct WireEntry {
    pub name: String, pub size: i64, pub is_dir: bool,
    #[serde(default = "ok_time", deserialize_with = "de_time")] pub modified: Result<Option<SystemTime>, ()>,
    #[serde(default)] pub sign: String, #[serde(default)] pub hash_info: Option<BTreeMap<String, String>>,
}
impl WireEntry {
    pub(crate) fn into_entry(self, dir: &str) -> Result<Entry, Error> { crate::path::validate_child(dir, &self.name)?; self.finish(dir) }
    pub(crate) fn into_file_entry(self, path: &str) -> Result<Entry, Error> {
        if let Some((p, _)) = crate::path::split(path) { crate::path::validate_child(p, &self.name)?; } else if !self.name.is_empty() { crate::path::validate_child("/", &self.name)?; }
        self.finish(path)
    }
    fn finish(self, path: &str) -> Result<Entry, Error> {
        let size = u64::try_from(self.size).map_err(|_| Error::protocol(path, format!("negative size for {:?}", self.name)))?;
        let modified = self.modified.map_err(|()| Error::protocol(path, format!("bad time for {:?}", self.name)))?;
        Ok(Entry { size, modified, hashes: self.hash_info.unwrap_or_default(), name: self.name, is_dir: self.is_dir, sign: self.sign })
    }
}

#[derive(Deserialize)] #[serde(from = "RawFileInfo")] pub(crate) struct WireFileInfo { pub entry: WireEntry, pub raw_url: String }
#[derive(Deserialize)] struct RawFileInfo {
    name: String, size: i64, is_dir: bool, #[serde(default = "ok_time", deserialize_with = "de_time")] modified: Result<Option<SystemTime>, ()>,
    #[serde(default)] sign: String, #[serde(default)] hash_info: Option<BTreeMap<String, String>>, #[serde(default)] raw_url: String,
}
impl From<RawFileInfo> for WireFileInfo {
    fn from(r: RawFileInfo) -> Self { Self { entry: WireEntry { name: r.name, size: r.size, is_dir: r.is_dir, modified: r.modified, sign: r.sign, hash_info: r.hash_info }, raw_url: r.raw_url } }
}

fn ok_headers() -> Result<HeaderMap, &'static str> { Ok(HeaderMap::new()) }
fn de_headers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Result<HeaderMap, &'static str>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Result<HeaderMap, &'static str>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("header map or null") }
        fn visit_none<E>(self) -> Result<Self::Value, E> { Ok(Ok(HeaderMap::new())) }
        fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { d.deserialize_map(self) }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            let (mut hdrs, mut err) = (HeaderMap::with_capacity(m.size_hint().unwrap_or(0)), None);
            while let Some((k, vs)) = m.next_entry::<Cow<'de, str>, Vec<Cow<'de, str>>>()? {
                let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else { err.get_or_insert("bad header name in link"); continue; };
                for v in vs { match HeaderValue::from_str(&v) { Ok(val) => { hdrs.append(name.clone(), val); } Err(_) => { err.get_or_insert("bad header value in link"); } } }
            }
            Ok(err.map_or(Ok(hdrs), Err))
        }
    }
    d.deserialize_option(V)
}

#[derive(Deserialize)] pub(crate) struct WireLink {
    pub url: String,
    #[serde(default = "ok_headers", deserialize_with = "de_headers")] header: Result<HeaderMap, &'static str>,
    #[serde(default, rename = "Expiration", alias = "expiration")] pub expiration: Option<i64>,
}
impl WireLink {
    pub(crate) fn into_link(self, path: &str, fetched_at: Instant) -> Result<Link, Error> {
        if self.url.is_empty() { return Err(Error::protocol(path, "the storage offers no direct link")); }
        let url = Url::parse(&self.url).map_err(|_| Error::protocol(path, "unparsable link"))?;
        if !matches!(url.scheme(), "http" | "https") { return Err(Error::protocol(path, "link is not http(s)")); }
        let headers = self.header.map_err(|msg| Error::protocol(path, msg))?;
        let expires_at = self.expiration.and_then(|n| fetched_at.checked_add(Duration::from_nanos(u64::try_from(n).unwrap_or(0))).or_else(|| fetched_at.checked_add(Duration::from_secs(86_400))));
        Ok(Link { url, headers, expires_at })
    }
}

/// Zero-dep exact ASCII RFC 3339 parser; maps `""` and `year <= 1` to `None`.
fn parse_time(s: &str) -> Result<Option<SystemTime>, ()> {
    if s.is_empty() { return Ok(None); }
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' { return Err(()); }
    let d2 = |i: usize| -> Result<u32, ()> { let (a, c) = (b[i].wrapping_sub(b'0'), b[i + 1].wrapping_sub(b'0')); (a < 10 && c < 10).then_some(u32::from(a) * 10 + u32::from(c)).ok_or(()) };
    let (y, mo, day, hr, mi, sec) = (d2(0)? * 100 + d2(2)?, d2(5)?, d2(8)?, d2(11)?, d2(14)?, d2(17)?);
    let max_d = match mo { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => 28 + u32::from((y % 4 == 0 && y % 100 != 0) || y % 400 == 0), _ => return Err(()) };
    if day == 0 || day > max_d || hr > 23 || mi > 59 || sec > 59 { return Err(()); }
    let (mut i, mut nanos) = (19, 0u32);
    if b.get(i) == Some(&b'.') {
        i += 1; let (start, mut scale) = (i, 100_000_000u32);
        while let Some(&c) = b.get(i) { let d = c.wrapping_sub(b'0'); if d >= 10 { break; } nanos += u32::from(d) * scale; scale /= 10; i += 1; }
        if i == start { return Err(()); }
    }
    let off = match b.get(i..) {
        Some([b'Z' | b'z']) => 0i64,
        Some([sign @ (b'+' | b'-'), _, _, b':', _, _]) => {
            let (oh, om) = (d2(i + 1)?, d2(i + 4)?);
            if oh > 23 || om > 59 { return Err(()); }
            let s = i64::from(oh) * 3600 + i64::from(om) * 60; if *sign == b'+' { s } else { -s }
        }
        _ => return Err(()),
    };
    if y <= 1 { return Ok(None); }
    let yi = i64::from(y) - i64::from(mo <= 2);
    let (era, yoe) = (yi.div_euclid(400), yi.rem_euclid(400) as u64);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) as u64 + 2) / 5 + u64::from(day) - 1;
    let secs = (era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468) * 86_400 + i64::from(hr) * 3600 + i64::from(mi) * 60 + i64::from(sec) - off;
    Ok(if secs >= 0 { SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos)) }
       else if nanos == 0 { SystemTime::UNIX_EPOCH.checked_sub(Duration::new(secs.unsigned_abs(), 0)) }
       else { SystemTime::UNIX_EPOCH.checked_sub(Duration::new((-secs - 1) as u64, 1_000_000_000 - nanos)) })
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
    fn rfc3339_parser_fuzz_and_boundaries() {
        assert_eq!((parse_time(""), parse_time("0000-01-01T00:00:00Z"), parse_time("0001-01-01T00:00:00Z")), (Ok(None), Ok(None), Ok(None)));
        assert_eq!((parse_time("1970-01-01T00:00:00Z"), parse_time("1969-12-31T23:59:59.25Z")), (Ok(Some(SystemTime::UNIX_EPOCH)), Ok(Some(SystemTime::UNIX_EPOCH - Duration::from_millis(750)))));
        let (utc, cst) = (parse_time("2024-05-01T12:00:00Z").unwrap().unwrap(), parse_time("2024-05-01 20:00:00.5+08:00").unwrap().unwrap());
        assert_eq!(cst.duration_since(utc).unwrap(), Duration::from_millis(500));
        assert!(parse_time("0002-01-01T00:00:00Z").is_ok() && parse_time("2000-02-29t00:00:00z").unwrap().is_some());
        for bad in ["yesterday", "2023-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2024-05-01T12:00:00.Z",
            "2024-05-01T24:00:00Z", "2024-05-01T12:00:00+24:00", "2024-05-01T12:00:00Z!", "0001-02-29T00:00:00Z"] { assert_eq!(parse_time(bad), Err(()), "{bad}"); }
        let mut seed = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5EED_0F11_5700_0001);
        for case in 0..300 {
            let (y, mo, day) = ((next(&mut seed) % 10_000) as u32, (next(&mut seed) % 14) as u32, (next(&mut seed) % 33) as u32);
            let (hr, mi, sec) = ((next(&mut seed) % 25) as u32, (next(&mut seed) % 61) as u32, (next(&mut seed) % 61) as u32);
            let max_d = match mo { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => 28 + u32::from((y % 4 == 0 && y % 100 != 0) || y % 400 == 0), _ => 0 };
            let valid = (1..=12).contains(&mo) && (1..=max_d).contains(&day) && hr <= 23 && mi <= 59 && sec <= 59;
            let sep = ['T', 't', ' '][(next(&mut seed) % 3) as usize];
            let f_len = (next(&mut seed) % 12) as usize;
            let frac = if f_len == 0 { String::new() } else { format!(".{:0>w$}", next(&mut seed) % 1_000_000_000, w = f_len) };
            let off = match next(&mut seed) % 4 {
                0 => "Z".into(), 1 => "z".into(),
                2 => format!("+{:02}:{:02}", next(&mut seed) % 24, next(&mut seed) % 60),
                _ => format!("-{:02}:{:02}", next(&mut seed) % 24, next(&mut seed) % 60),
            };
            let ts = format!("{y:04}-{mo:02}-{day:02}{sep}{hr:02}:{mi:02}:{sec:02}{frac}{off}");
            let res = parse_time(&ts);
            assert_eq!(res.is_ok(), valid, "case {case}: {ts} -> {res:?}");
            if valid && y <= 1 { assert_eq!(res, Ok(None), "case {case}: {ts}"); }
        }
    }

    #[test]
    fn wire_entry_file_info_and_link_validation() {
        let e = serde_json::from_value::<WireEntry>(serde_json::json!({"name": "a.mp3", "size": 5, "is_dir": false, "modified": null, "hash_info": {"md5": "ab"}})).unwrap().into_entry("/w").unwrap();
        assert_eq!((e.modified, e.hashes["md5"].as_str()), (None, "ab"));
        let fi: WireFileInfo = serde_json::from_value(serde_json::json!({"name": "", "size": 0, "is_dir": true, "modified": "0002-01-01T00:00:00Z", "raw_url": "https://x/f?s=1"})).unwrap();
        assert!(fi.entry.into_file_entry("/").unwrap().is_dir && fi.raw_url == "https://x/f?s=1");
        for bad in ["..", "a/b", "a\\b", "a\0b"] {
            assert!(matches!(serde_json::from_value::<WireEntry>(serde_json::json!({"name": bad, "size": 0, "is_dir": false})).unwrap().into_file_entry("/"), Err(Error::InvalidPath { .. })));
            assert!(matches!(serde_json::from_value::<WireEntry>(serde_json::json!({"name": bad, "size": 0, "is_dir": false})).unwrap().into_entry("/w"), Err(Error::InvalidPath { .. })));
        }
        assert!(matches!(serde_json::from_value::<WireEntry>(serde_json::json!({"name": "a", "size": -1, "is_dir": false})).unwrap().into_entry("/w"), Err(Error::Protocol { .. })));
        assert!(matches!(serde_json::from_value::<WireEntry>(serde_json::json!({"name": "a.mp3", "size": 1, "is_dir": false, "modified": "bad"})).unwrap().into_entry("/w"), Err(Error::Protocol { message, .. }) if message.contains("a.mp3")));
        let now = Instant::now();
        for bad_url in ["", "ftp://a/f", "file:///etc/passwd", "not a url"] { assert!(matches!(serde_json::from_value::<WireLink>(serde_json::json!({"url": bad_url})).unwrap().into_link("/f", now), Err(Error::Protocol { .. }))); }
        for bad_hdr in [serde_json::json!({"bad name": ["v"]}), serde_json::json!({"X-A": ["bad\nval"]})] { assert!(matches!(serde_json::from_value::<WireLink>(serde_json::json!({"url": "https://a/f", "header": bad_hdr})).unwrap().into_link("/f", now), Err(Error::Protocol { .. }))); }
        for exp in [i64::MIN, -5, 0, 1, 90_000_000_000, i64::MAX] {
            let link = serde_json::from_value::<WireLink>(serde_json::json!({"url": "https://a/f", "header": {"X-M": ["1", "2"]}, "expiration": exp})).unwrap().into_link("/f", now).unwrap();
            let vals: Vec<_> = link.headers.get_all("x-m").iter().map(|v| v.to_str().unwrap()).collect();
            assert_eq!(vals, ["1", "2"]);
            let t = link.expires_at.unwrap();
            assert!(if exp <= 0 { t == now } else { t >= now });
        }
        assert_eq!(serde_json::from_value::<WireLink>(serde_json::json!({"url": "https://a/f", "header": null})).unwrap().into_link("/f", now).unwrap().expires_at, None);
    }
}
