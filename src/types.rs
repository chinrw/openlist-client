//! Public response types and the wire shapes they are parsed from.

use crate::Error;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fmt,
    time::{Duration, Instant, SystemTime},
};
use url::Url;

type TimeRes = Result<Option<SystemTime>, ()>;
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub sign: String,
    pub hashes: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
    pub provider: String,
    pub fetched_at: Instant,
}
#[derive(Clone)]
pub struct Link {
    pub url: Url,
    pub headers: HeaderMap,
    pub expires_at: Option<Instant>,
}
#[derive(Clone)]
pub struct FileInfo {
    pub entry: Entry,
    pub raw_url: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    pub path: String,
    pub entry: Entry,
}
/// How OpenList accepted a [`crate::Client::move_entries`] call.
///
/// Same-storage native moves normally complete before the request returns
/// (`Immediate`). Cross-storage moves, or storages without a native move,
/// are accepted as background tasks (`Queued`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveOutcome {
    /// OpenList reported the move finished before returning.
    Immediate,
    /// OpenList accepted the move as background tasks; entries may still be
    /// moving when this call returns.
    Queued { task_ids: Vec<String> },
}
#[derive(Debug, Default)]
pub struct PartialWalk {
    pub entries: Vec<WalkEntry>,
    pub failed: Vec<(String, Error)>,
    pub ambiguous: Vec<String>,
}
impl PartialWalk {
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty() && self.ambiguous.is_empty()
    }
}
impl Listing {
    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }
    /// Order-independent SHA-256 digest of every entry's `(name, is_dir, size, modified)`.
    pub fn digest(&self) -> ListingDigest {
        fn k(e: &Entry) -> (&[u8], bool, u64, Option<SystemTime>) {
            (e.name.as_bytes(), e.is_dir, e.size, e.modified)
        }
        let (mut h, mut b) = (Sha256::new(), Vec::from(&b"openlist-listing-v1\0"[..]));
        let mut feed = |e: &Entry| {
            let ns = e.modified.map(|t| {
                t.duration_since(SystemTime::UNIX_EPOCH).map_or_else(
                    |x| -(x.duration().as_nanos() as i128),
                    |d| d.as_nanos() as i128,
                )
            });
            b.extend((e.name.len() as u64).to_le_bytes());
            b.extend(e.name.as_bytes());
            b.push(u8::from(e.is_dir));
            b.extend(e.size.to_le_bytes());
            b.push(u8::from(ns.is_some()));
            b.extend(ns.unwrap_or(0).to_le_bytes());
            if b.len() >= 4096 {
                h.update(&b);
                b.clear();
            }
        };
        if self.entries.is_sorted_by(|a, b| k(a) <= k(b)) {
            self.entries.iter().for_each(&mut feed);
        } else {
            let mut v: Vec<_> = self.entries.iter().collect();
            v.sort_unstable_by_key(|e| k(e));
            v.into_iter().for_each(&mut feed);
        }
        h.update(&b);
        ListingDigest(h.finalize().into())
    }
}
const HEX_LUT: [u8; 256] = {
    let (mut t, mut i) = ([255; 256], 0u8);
    while i < 16 {
        t[(if i < 10 { b'0' + i } else { b'a' + i - 10 }) as usize] = i;
        if i >= 10 {
            t[(b'A' + i - 10) as usize] = i;
        }
        i += 1;
    }
    t
};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListingDigest([u8; 32]);
impl ListingDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn from_hex(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, s) in out.iter_mut().enumerate() {
            let (hi, lo) = (HEX_LUT[b[2 * i] as usize], HEX_LUT[b[2 * i + 1] as usize]);
            if (hi | lo) >= 16 {
                return None;
            }
            *s = (hi << 4) | lo;
        }
        Some(Self(out))
    }
}
impl fmt::Display for ListingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const H: &[u8] = b"0123456789abcdef";
        let mut b = [0u8; 64];
        for (i, &x) in self.0.iter().enumerate() {
            (b[2 * i], b[2 * i + 1]) = (H[(x >> 4) as usize], H[(x & 15) as usize]);
        }
        f.write_str(std::str::from_utf8(&b).unwrap())
    }
}
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Entry({:?}, {}, signed: {})",
            self.name,
            self.size,
            !self.sign.is_empty()
        )
    }
}
impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Link({:?}, {:?})",
            redact_url(self.url.as_str()),
            self.headers.keys().collect::<Vec<_>>()
        )
    }
}
impl fmt::Debug for FileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FileInfo({:?}, {:?})",
            self.entry,
            redact_url(&self.raw_url)
        )
    }
}
pub(crate) fn redact_url(url: &str) -> Cow<'_, str> {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    let Some(a) = base.find("://").map(|i| i + 3) else {
        return Cow::Borrowed(base);
    };
    let end = base[a..].find('/').map_or(base.len(), |i| a + i);
    base[a..end].rfind('@').map_or(Cow::Borrowed(base), |at| {
        Cow::Owned([&base[..a], &base[a + at + 1..]].concat())
    })
}
#[derive(Deserialize)]
pub(crate) struct Envelope<T> {
    pub code: i64,
    #[serde(default)]
    pub message: String,
    pub data: Option<T>,
}
#[derive(Serialize)]
pub(crate) struct ListRequest<'a> {
    pub path: &'a str,
    pub password: &'a str,
    pub page: u32,
    pub per_page: u32,
    pub refresh: bool,
}
#[derive(Serialize)]
pub(crate) struct PathRequest<'a> {
    pub path: &'a str,
    pub password: &'a str,
}
#[derive(Serialize)]
pub(crate) struct RemoveRequest<'a> {
    pub dir: &'a str,
    pub names: &'a [String],
}
#[derive(Serialize)]
pub(crate) struct MkdirRequest<'a> {
    pub path: &'a str,
}
#[derive(Serialize)]
pub(crate) struct MoveRequest<'a> {
    pub src_dir: &'a str,
    pub dst_dir: &'a str,
    pub names: &'a [String],
}
#[derive(Serialize)]
pub(crate) struct RenameRequest<'a> {
    pub path: &'a str,
    pub name: &'a str,
}
pub(crate) fn parse_move_outcome(
    path: &str,
    data: serde_json::Value,
) -> Result<MoveOutcome, Error> {
    match data {
        serde_json::Value::Null | serde_json::Value::String(_) => Ok(MoveOutcome::Immediate),
        serde_json::Value::Object(map) => match map.get("tasks") {
            None | Some(serde_json::Value::Null) => Ok(MoveOutcome::Immediate),
            Some(serde_json::Value::Array(tasks)) if tasks.is_empty() => Ok(MoveOutcome::Immediate),
            Some(serde_json::Value::Array(tasks)) => {
                let mut task_ids = Vec::with_capacity(tasks.len());
                for task in tasks {
                    let Some(id) = task
                        .as_object()
                        .and_then(|obj| obj.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|id| !id.is_empty())
                    else {
                        return Err(Error::protocol(path, "malformed task in fs/move response"));
                    };
                    task_ids.push(id.to_owned());
                }
                Ok(MoveOutcome::Queued { task_ids })
            }
            Some(_) => Err(Error::protocol(
                path,
                "malformed tasks field in fs/move response",
            )),
        },
        _ => Err(Error::protocol(path, "unexpected fs/move response data")),
    }
}
#[derive(Serialize)]
pub(crate) struct LoginRequest<'a> {
    pub username: &'a str,
    pub password: &'a str,
}
#[derive(Deserialize)]
pub(crate) struct LoginData {
    pub token: String,
}
#[derive(Deserialize)]
pub(crate) struct WireListing {
    pub content: Option<Vec<WireEntry>>,
    pub total: u64,
    #[serde(default)]
    pub provider: String,
}
fn ok_time() -> TimeRes {
    Ok(None)
}
fn de_time<'de, D: Deserializer<'de>>(d: D) -> Result<TimeRes, D::Error> {
    Ok(Option::<Cow<'de, str>>::deserialize(d)?.map_or(Ok(None), |s| parse_time(&s)))
}
#[derive(Deserialize)]
pub(crate) struct WireEntry {
    pub name: String,
    pub size: i64,
    pub is_dir: bool,
    #[serde(default = "ok_time", deserialize_with = "de_time")]
    pub modified: TimeRes,
    #[serde(default)]
    pub sign: String,
    #[serde(default)]
    pub hash_info: Option<BTreeMap<String, String>>,
}
impl WireEntry {
    pub(crate) fn into_entry(self, dir: &str) -> Result<Entry, Error> {
        crate::path::validate_child(dir, &self.name)?;
        self.finish(dir)
    }
    pub(crate) fn into_file_entry(self, p: &str) -> Result<Entry, Error> {
        if let Some((d, _)) = crate::path::split(p) {
            crate::path::validate_child(d, &self.name)?;
        } else if !self.name.is_empty() {
            crate::path::validate_child("/", &self.name)?;
        }
        self.finish(p)
    }
    fn finish(self, p: &str) -> Result<Entry, Error> {
        let size = u64::try_from(self.size).map_err(|_| Error::protocol(p, "negative size"))?;
        let modified = self.modified.map_err(|()| Error::protocol(p, "bad time"))?;
        Ok(Entry {
            name: self.name,
            is_dir: self.is_dir,
            size,
            modified,
            sign: self.sign,
            hashes: self.hash_info.unwrap_or_default(),
        })
    }
}
#[derive(Deserialize)]
pub(crate) struct WireFileInfo {
    #[serde(flatten)]
    pub entry: WireEntry,
    #[serde(default)]
    pub raw_url: String,
}
#[derive(Deserialize)]
pub(crate) struct WireLink {
    pub url: String,
    #[serde(default)]
    header: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, rename = "Expiration", alias = "expiration")]
    pub expiration: Option<i64>,
}
impl WireLink {
    pub(crate) fn into_link(self, p: &str, at: Instant) -> Result<Link, Error> {
        let url = Url::parse(&self.url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .ok_or_else(|| Error::protocol(p, "invalid link URL"))?;
        let mut headers = HeaderMap::new();
        for (k, vs) in self.header.unwrap_or_default() {
            let n = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| Error::protocol(p, "bad header name"))?;
            for v in vs {
                headers.append(
                    n.clone(),
                    HeaderValue::from_str(&v)
                        .map_err(|_| Error::protocol(p, "bad header value"))?,
                );
            }
        }
        let expires_at = self.expiration.and_then(|n| {
            at.checked_add(Duration::from_nanos(u64::try_from(n).unwrap_or(0)))
                .or_else(|| at.checked_add(Duration::from_secs(86_400)))
        });
        Ok(Link {
            url,
            headers,
            expires_at,
        })
    }
}
fn parse_time(s: &str) -> TimeRes {
    let b = s.as_bytes();
    if b.is_empty() {
        return Ok(None);
    }
    if b.len() < 20
        || (b[4], b[7], b[13], b[16]) != (b'-', b'-', b':', b':')
        || !b"Tt ".contains(&b[10])
    {
        return Err(());
    }
    let d2 = |i: usize| {
        let (a, c) = (b[i].wrapping_sub(b'0'), b[i + 1].wrapping_sub(b'0'));
        (a < 10 && c < 10)
            .then_some(u32::from(a) * 10 + u32::from(c))
            .ok_or(())
    };
    let (y, mo, d, h, m, sec) = (
        d2(0)? * 100 + d2(2)?,
        d2(5)?,
        d2(8)?,
        d2(11)?,
        d2(14)?,
        d2(17)?,
    );
    let lp = u32::from((y % 4 == 0 && y % 100 != 0) || y % 400 == 0);
    let md = *[31, 28 + lp, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        .get(mo.wrapping_sub(1) as usize)
        .ok_or(())?;
    if d == 0 || d > md || h > 23 || m > 59 || sec > 59 {
        return Err(());
    }
    let (mut i, mut ns) = (19, 0u32);
    if b.get(i) == Some(&b'.') {
        let (st, mut sc) = (i + 1, 100_000_000u32);
        i = st;
        while let Some(&c) = b.get(i)
            && c.is_ascii_digit()
        {
            (ns, sc, i) = (ns + u32::from(c - b'0') * sc, sc / 10, i + 1);
        }
        if i == st {
            return Err(());
        }
    }
    let off = match b.get(i..) {
        Some([b'Z' | b'z']) => 0i64,
        Some([sg @ (b'+' | b'-'), _, _, b':', _, _]) => {
            let (oh, om) = (d2(i + 1)?, d2(i + 4)?);
            if oh > 23 || om > 59 {
                return Err(());
            }
            (i64::from(oh) * 3600 + i64::from(om) * 60) * if *sg == b'+' { 1 } else { -1 }
        }
        _ => return Err(()),
    };
    if y <= 1 {
        return Ok(None);
    }
    let yi = i64::from(y) - i64::from(mo <= 2);
    let (era, yoe) = (yi.div_euclid(400), yi.rem_euclid(400) as u64);
    let doy = (153 * u64::from(if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + u64::from(d) - 1;
    let secs = (era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468) * 86_400
        + i64::from(h) * 3600
        + i64::from(m) * 60
        + i64::from(sec)
        - off;
    Ok(if secs >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs as u64, ns))
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(Duration::new(
            (!secs).unsigned_abs() + u64::from(ns == 0),
            if ns == 0 { 0 } else { 1_000_000_000 - ns },
        ))
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str as j;
    #[test]
    fn rfc3339_fuzz() {
        let ep = SystemTime::UNIX_EPOCH;
        assert!(
            parse_time("").unwrap().is_none()
                && parse_time("0001-01-01T00:00:00Z").unwrap().is_none()
        );
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Ok(Some(ep)));
        assert_eq!(
            parse_time("1969-12-31T23:59:59.25Z"),
            Ok(Some(ep - Duration::from_millis(750)))
        );
        assert!(
            parse_time("2024-05-01 20:00:00.5+08:00").unwrap()
                > parse_time("2024-05-01T12:00:00Z").unwrap()
        );
        assert!(
            parse_time("0002-01-01T00:00:00Z").is_ok()
                && parse_time("2000-02-29t00:00:00z").unwrap().is_some()
        );
        for b in "bad|2023-02-29T00:00:00Z|1900-02-29T00:00:00Z|2024-05-01T12:00:00.Z|2024-05-01T24:00:00Z|2024-05-01T12:00:00+24:00|2024-05-01T12:00:00Z!|0001-02-29T00:00:00Z".split('|') { assert!(parse_time(b).is_err()); }
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_0F11_5700_0001u64);
        let mut r = |n: u64| {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            (((z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB)) >> 31) % n
        };
        for c in 0..300 {
            let (y, mo, d, h, m, sec) = (r(10_000), r(14), r(33), r(25), r(61), r(61));
            let lp = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            let md = if mo == 2 {
                28 + u64::from(lp)
            } else if matches!(mo, 4 | 6 | 9 | 11) {
                30
            } else if (1..=12).contains(&mo) {
                31
            } else {
                0
            };
            let ok =
                (1..=12).contains(&mo) && (1..=md).contains(&d) && h <= 23 && m <= 59 && sec <= 59;
            let (sep, fl) = (b"Tt "[r(3) as usize] as char, r(12) as usize);
            let frac = if fl == 0 {
                String::new()
            } else {
                format!(".{:0>fl$}", r(1_000_000_000))
            };
            let off = match r(4) {
                0 => "Z".into(),
                1 => "z".into(),
                k => format!(
                    "{}{:02}:{:02}",
                    if k == 2 { '+' } else { '-' },
                    r(24),
                    r(60)
                ),
            };
            let ts = format!("{y:04}-{mo:02}-{d:02}{sep}{h:02}:{m:02}:{sec:02}{frac}{off}");
            let res = parse_time(&ts);
            assert!(
                res.is_ok() == ok && (!ok || y > 1 || res == Ok(None)),
                "c{c}:{ts}"
            );
        }
    }
    #[test]
    fn wire_validation() {
        let e = j::<WireEntry>(
            r#"{"name":"a.mp3","size":5,"is_dir":false,"modified":null,"hash_info":{"md5":"ab"}}"#,
        )
        .unwrap()
        .into_entry("/w")
        .unwrap();
        let fi = j::<WireFileInfo>(r#"{"name":"","size":0,"is_dir":true,"modified":"0002-01-01T00:00:00Z","raw_url":"https://x/f?s=1"}"#).unwrap();
        assert!(
            e.modified.is_none()
                && e.hashes["md5"] == "ab"
                && fi.entry.into_file_entry("/").unwrap().is_dir
                && fi.raw_url == "https://x/f?s=1"
        );
        for bad in [".", "..", "a/b", "a\\\\b", "a\\u0000b"] {
            let t = format!(r#"{{"name":"{bad}","size":0,"is_dir":false}}"#);
            assert!(
                j::<WireEntry>(&t).unwrap().into_file_entry("/").is_err()
                    && j::<WireEntry>(&t).unwrap().into_file_entry("/w/f").is_err()
                    && j::<WireEntry>(&t).unwrap().into_entry("/w").is_err()
            );
        }
        for bad in [
            r#"{"name":"","size":0,"is_dir":false}"#,
            r#"{"name":"a","size":-1,"is_dir":false}"#,
            r#"{"name":"a.mp3","size":1,"is_dir":false,"modified":"bad"}"#,
        ] {
            assert!(
                j::<WireEntry>(bad)
                    .unwrap()
                    .into_file_entry("/w/f")
                    .is_err()
            );
        }
        let (now, mut s) = (Instant::now(), 0x5EED_0F11_5700_0029u64);
        let mut r = || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            s
        };
        for raw in r#"{"url":""}|{"url":"ftp://a/f"}|{"url":"file:///x"}|{"url":"bad"}|{"url":"https://a/f","header":{"bad name":["v"]}}|{"url":"https://a/f","header":{"X-A":["bad\nval"]}}|{"url":"https://a/f","header":null}"#.split('|') { assert_eq!(j::<WireLink>(raw).unwrap().into_link("/f", now).is_ok(), raw.contains("null")); }
        for exp in [i64::MIN, -5, 0, 1, 90_000_000_000, i64::MAX]
            .into_iter()
            .chain((0..32).map(|_| r() as i64))
        {
            let l = j::<WireLink>(&format!(
                r#"{{"url":"https://a/f","header":{{"X-M":["1","2"]}},"expiration":{exp}}}"#
            ))
            .unwrap()
            .into_link("/f", now)
            .unwrap();
            assert!(
                l.headers
                    .get_all("x-m")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .eq(["1", "2"])
                    && if exp <= 0 {
                        l.expires_at == Some(now)
                    } else {
                        l.expires_at.unwrap() >= now
                    }
            );
        }
    }
    #[test]
    fn move_outcome_distinguishes_immediate_queued_and_malformed() {
        assert_eq!(
            parse_move_outcome("/a", serde_json::Value::Null).unwrap(),
            MoveOutcome::Immediate
        );
        assert_eq!(
            parse_move_outcome("/a", serde_json::json!({"message": "ok"})).unwrap(),
            MoveOutcome::Immediate
        );
        assert_eq!(
            parse_move_outcome("/a", serde_json::json!({"tasks": []})).unwrap(),
            MoveOutcome::Immediate
        );
        assert_eq!(
            parse_move_outcome("/a", serde_json::json!({"tasks": null})).unwrap(),
            MoveOutcome::Immediate
        );
        assert_eq!(
            parse_move_outcome("/a", serde_json::json!("done")).unwrap(),
            MoveOutcome::Immediate
        );
        assert_eq!(
            parse_move_outcome(
                "/a",
                serde_json::json!({"tasks": [{"id": "t-1", "state": 0}, {"id": "t-2"}]})
            )
            .unwrap(),
            MoveOutcome::Queued {
                task_ids: vec!["t-1".into(), "t-2".into()],
            }
        );
        for bad in [
            serde_json::json!({"tasks": "not-an-array"}),
            serde_json::json!({"tasks": [{}]}),
            serde_json::json!({"tasks": [{"id": ""}]}),
            serde_json::json!(42),
            serde_json::json!([1, 2]),
        ] {
            assert!(matches!(
                parse_move_outcome("/a", bad),
                Err(Error::Protocol { .. })
            ));
        }
    }
}
