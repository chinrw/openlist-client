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
        fn key(e: &Entry) -> (&[u8], bool, u64, Option<SystemTime>) {
            (e.name.as_bytes(), e.is_dir, e.size, e.modified)
        }
        let mut h = Sha256::new();
        h.update(b"openlist-listing-v1\0");
        let mut feed = |e: &Entry| {
            let ns = e
                .modified
                .map(|t| match t.duration_since(SystemTime::UNIX_EPOCH) {
                    Ok(d) => d.as_nanos() as i128,
                    Err(x) => -(x.duration().as_nanos() as i128),
                });
            h.update((e.name.len() as u64).to_le_bytes());
            h.update(e.name.as_bytes());
            let mut r = [0u8; 26];
            r[0] = u8::from(e.is_dir);
            r[1..9].copy_from_slice(&e.size.to_le_bytes());
            r[9] = u8::from(ns.is_some());
            r[10..26].copy_from_slice(&ns.unwrap_or(0).to_le_bytes());
            h.update(r);
        };
        if self.entries.is_sorted_by(|a, b| key(a) <= key(b)) {
            self.entries.iter().for_each(&mut feed);
        } else {
            let mut v: Vec<&Entry> = self.entries.iter().collect();
            v.sort_unstable_by(|a, b| key(a).cmp(&key(b)));
            v.into_iter().for_each(&mut feed);
        }
        ListingDigest(h.finalize().into())
    }
}

const HEX_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0xff; 256], 0u8);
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
        for (i, slot) in out.iter_mut().enumerate() {
            let (hi, lo) = (HEX_LUT[b[2 * i] as usize], HEX_LUT[b[2 * i + 1] as usize]);
            if (hi | lo) >= 16 {
                return None;
            }
            *slot = (hi << 4) | lo;
        }
        Some(Self(out))
    }
}
impl fmt::Display for ListingDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, &b) in self.0.iter().enumerate() {
            (buf[2 * i], buf[2 * i + 1]) = (HEX[(b >> 4) as usize], HEX[(b & 15) as usize]);
        }
        f.write_str(std::str::from_utf8(&buf).expect("hex"))
    }
}
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (n, d, sz, m, sg, h) = (
            &self.name,
            self.is_dir,
            self.size,
            self.modified,
            !self.sign.is_empty(),
            &self.hashes,
        );
        write!(
            f,
            "Entry {{ name: {n:?}, is_dir: {d}, size: {sz}, modified: {m:?}, signed: {sg}, hashes: {h:?} }}"
        )
    }
}
impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (u, h, e) = (
            redact_url(self.url.as_str()),
            self.headers.keys().collect::<Vec<_>>(),
            self.expires_at,
        );
        write!(
            f,
            "Link {{ url: {u:?}, headers: {h:?}, expires_at: {e:?} }}"
        )
    }
}
impl fmt::Debug for FileInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FileInfo {{ entry: {:?}, raw_url: {:?} }}",
            self.entry,
            redact_url(&self.raw_url).as_ref()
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
    pub(crate) fn into_file_entry(self, path: &str) -> Result<Entry, Error> {
        if let Some((p, _)) = crate::path::split(path) {
            crate::path::validate_child(p, &self.name)?;
        } else if !self.name.is_empty() {
            crate::path::validate_child("/", &self.name)?;
        }
        self.finish(path)
    }
    fn finish(self, path: &str) -> Result<Entry, Error> {
        let size = u64::try_from(self.size)
            .map_err(|_| Error::protocol(path, format!("negative size for {:?}", self.name)))?;
        let modified = self
            .modified
            .map_err(|()| Error::protocol(path, format!("bad time for {:?}", self.name)))?;
        let (hashes, name, is_dir, sign) = (
            self.hash_info.unwrap_or_default(),
            self.name,
            self.is_dir,
            self.sign,
        );
        Ok(Entry {
            name,
            is_dir,
            size,
            modified,
            sign,
            hashes,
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
    pub(crate) fn into_link(self, path: &str, at: Instant) -> Result<Link, Error> {
        let url = Url::parse(&self.url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .ok_or_else(|| Error::protocol(path, "invalid link URL"))?;
        let mut headers = HeaderMap::new();
        for (k, vs) in self.header.unwrap_or_default() {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| Error::protocol(path, "bad header name"))?;
            for v in vs {
                headers.append(
                    name.clone(),
                    HeaderValue::from_str(&v)
                        .map_err(|_| Error::protocol(path, "bad header value"))?,
                );
            }
        }
        let expires_at = self.expiration.and_then(|n| {
            let d = Duration::from_nanos(u64::try_from(n).unwrap_or(0));
            at.checked_add(d)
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
        || !matches!(b[10], b'T' | b't' | b' ')
    {
        return Err(());
    }
    let d2 = |i: usize| match (b[i].wrapping_sub(b'0'), b[i + 1].wrapping_sub(b'0')) {
        (a @ 0..=9, c @ 0..=9) => Ok(u32::from(a) * 10 + u32::from(c)),
        _ => Err(()),
    };
    let (y, mo, day, hr, mi, sec) = (
        d2(0)? * 100 + d2(2)?,
        d2(5)?,
        d2(8)?,
        d2(11)?,
        d2(14)?,
        d2(17)?,
    );
    let leap = u32::from((y % 4 == 0 && y % 100 != 0) || y % 400 == 0);
    let max_d = *[31, 28 + leap, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        .get(mo.wrapping_sub(1) as usize)
        .ok_or(())?;
    if day == 0 || day > max_d || hr > 23 || mi > 59 || sec > 59 {
        return Err(());
    }
    let (mut i, mut ns) = (19, 0u32);
    if b.get(i) == Some(&b'.') {
        i += 1;
        let (st, mut sc) = (i, 100_000_000u32);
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
        Some([sgn @ (b'+' | b'-'), _, _, b':', _, _]) => {
            let (oh, om) = (d2(i + 1)?, d2(i + 4)?);
            if oh > 23 || om > 59 {
                return Err(());
            }
            (i64::from(oh) * 3600 + i64::from(om) * 60) * if *sgn == b'+' { 1 } else { -1 }
        }
        _ => return Err(()),
    };
    if y <= 1 {
        return Ok(None);
    }
    let yi = i64::from(y) - i64::from(mo <= 2);
    let (era, yoe) = (yi.div_euclid(400), yi.rem_euclid(400) as u64);
    let doy = (153 * u64::from(if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + u64::from(day) - 1;
    let secs = (era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468) * 86_400
        + i64::from(hr) * 3600
        + i64::from(mi) * 60
        + i64::from(sec)
        - off;
    Ok(if secs >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs as u64, ns))
    } else {
        let (s, n) = if ns == 0 {
            (secs.unsigned_abs(), 0)
        } else {
            ((-secs - 1) as u64, 1_000_000_000 - ns)
        };
        SystemTime::UNIX_EPOCH.checked_sub(Duration::new(s, n))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str as j;
    fn r(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    #[test]
    fn rfc3339_parser_fuzz_and_boundaries() {
        let ep = SystemTime::UNIX_EPOCH;
        assert_eq!(
            (
                parse_time(""),
                parse_time("0000-01-01T00:00:00Z"),
                parse_time("0001-01-01T00:00:00Z")
            ),
            (Ok(None), Ok(None), Ok(None))
        );
        assert_eq!(
            (
                parse_time("1970-01-01T00:00:00Z"),
                parse_time("1969-12-31T23:59:59.25Z")
            ),
            (Ok(Some(ep)), Ok(Some(ep - Duration::from_millis(750))))
        );
        let (cst, utc) = (
            parse_time("2024-05-01 20:00:00.5+08:00").unwrap().unwrap(),
            parse_time("2024-05-01T12:00:00Z").unwrap().unwrap(),
        );
        assert!(
            cst.duration_since(utc).unwrap() == Duration::from_millis(500)
                && parse_time("0002-01-01T00:00:00Z").is_ok()
                && parse_time("2000-02-29t00:00:00z").unwrap().is_some()
        );
        for bad in [
            "yesterday",
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2024-05-01T12:00:00.Z",
            "2024-05-01T24:00:00Z",
            "2024-05-01T12:00:00+24:00",
            "2024-05-01T12:00:00Z!",
            "0001-02-29T00:00:00Z",
        ] {
            assert_eq!(parse_time(bad), Err(()), "{bad}");
        }
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_0F11_5700_0001);
        for case in 0..300 {
            let (y, mo, day, hr, mi, sec) = (
                (r(&mut s) % 10_000) as u32,
                (r(&mut s) % 14) as u32,
                (r(&mut s) % 33) as u32,
                (r(&mut s) % 25) as u32,
                (r(&mut s) % 61) as u32,
                (r(&mut s) % 61) as u32,
            );
            let leap = u32::from((y % 4 == 0 && y % 100 != 0) || y % 400 == 0);
            let md = [31, 28 + leap, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
                .get(mo.wrapping_sub(1) as usize)
                .copied()
                .unwrap_or(0);
            let ok = (1..=12).contains(&mo)
                && (1..=md).contains(&day)
                && hr <= 23
                && mi <= 59
                && sec <= 59;
            let (sep, fl) = (
                ['T', 't', ' '][(r(&mut s) % 3) as usize],
                (r(&mut s) % 12) as usize,
            );
            let frac = if fl == 0 {
                String::new()
            } else {
                format!(".{:0>fl$}", r(&mut s) % 1_000_000_000)
            };
            let off = match r(&mut s) % 4 {
                0 => "Z".into(),
                1 => "z".into(),
                k => format!(
                    "{}{:02}:{:02}",
                    if k == 2 { '+' } else { '-' },
                    r(&mut s) % 24,
                    r(&mut s) % 60
                ),
            };
            let ts = format!("{y:04}-{mo:02}-{day:02}{sep}{hr:02}:{mi:02}:{sec:02}{frac}{off}");
            let res = parse_time(&ts);
            assert!(
                res.is_ok() == ok && (!ok || y > 1 || res == Ok(None)),
                "c{case}: {ts}"
            );
        }
    }
    #[test]
    fn wire_entry_file_info_and_link_validation() {
        let e = j::<WireEntry>(
            r#"{"name":"a.mp3","size":5,"is_dir":false,"modified":null,"hash_info":{"md5":"ab"}}"#,
        )
        .unwrap()
        .into_entry("/w")
        .unwrap();
        assert_eq!((e.modified, e.hashes["md5"].as_str()), (None, "ab"));
        let fi = j::<WireFileInfo>(r#"{"name":"","size":0,"is_dir":true,"modified":"0002-01-01T00:00:00Z","raw_url":"https://x/f?s=1"}"#).unwrap();
        assert!(fi.entry.into_file_entry("/").unwrap().is_dir && fi.raw_url == "https://x/f?s=1");
        for bad in [".", "..", "a/b", "a\\\\b", "a\\u0000b"] {
            let txt = format!(r#"{{"name":"{bad}","size":0,"is_dir":false}}"#);
            let (e1, e2, e3) = (
                j::<WireEntry>(&txt).unwrap().into_file_entry("/"),
                j::<WireEntry>(&txt).unwrap().into_file_entry("/w/f"),
                j::<WireEntry>(&txt).unwrap().into_entry("/w"),
            );
            assert!(matches!(
                (e1, e2, e3),
                (
                    Err(Error::InvalidPath { .. }),
                    Err(Error::InvalidPath { .. }),
                    Err(Error::InvalidPath { .. })
                )
            ));
        }
        assert!(matches!(
            j::<WireEntry>(r#"{"name":"","size":0,"is_dir":false}"#)
                .unwrap()
                .into_file_entry("/w/f"),
            Err(Error::InvalidPath { .. })
        ));
        assert!(matches!(
            j::<WireEntry>(r#"{"name":"a","size":-1,"is_dir":false}"#)
                .unwrap()
                .into_entry("/w"),
            Err(Error::Protocol { .. })
        ));
        assert!(
            matches!(j::<WireEntry>(r#"{"name":"a.mp3","size":1,"is_dir":false,"modified":"bad"}"#).unwrap().into_entry("/w"), Err(Error::Protocol { message, .. }) if message.contains("a.mp3"))
        );
        let now = Instant::now();
        for bad in ["", "ftp://a/f", "file:///etc/passwd", "not a url"] {
            assert!(
                j::<WireLink>(&format!(r#"{{"url":"{bad}"}}"#))
                    .unwrap()
                    .into_link("/f", now)
                    .is_err()
            );
        }
        for hdr in [r#"{"bad name":["v"]}"#, r#"{"X-A":["bad\nval"]}"#] {
            assert!(
                j::<WireLink>(&format!(r#"{{"url":"https://a/f","header":{hdr}}}"#))
                    .unwrap()
                    .into_link("/f", now)
                    .is_err()
            );
        }
        let mut s = 0x5EED_0F11_5700_0029u64;
        for exp in [i64::MIN, -5, 0, 1, 90_000_000_000, i64::MAX]
            .into_iter()
            .chain((0..32).map(|_| r(&mut s) as i64))
        {
            let link = j::<WireLink>(&format!(
                r#"{{"url":"https://a/f","header":{{"X-M":["1","2"]}},"expiration":{exp}}}"#
            ))
            .unwrap()
            .into_link("/f", now)
            .unwrap();
            let vals: Vec<_> = link
                .headers
                .get_all("x-m")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            let t = link.expires_at.unwrap();
            assert!(vals == ["1", "2"] && if exp <= 0 { t == now } else { t >= now });
        }
        assert_eq!(
            j::<WireLink>(r#"{"url":"https://a/f","header":null}"#)
                .unwrap()
                .into_link("/f", now)
                .unwrap()
                .expires_at,
            None
        );
    }
}
