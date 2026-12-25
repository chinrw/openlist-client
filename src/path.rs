//! OpenList paths are absolute, `/`-separated, and compared byte for byte.

use crate::Error;
use std::borrow::Cow;

pub fn normalize(p: &str) -> Result<String, Error> {
    Ok(norm(p, None)?.into_owned())
}
pub(crate) fn normalize_cow(p: &str) -> Result<Cow<'_, str>, Error> {
    norm(p, None)
}
pub fn join(d: &str, n: &str) -> Result<String, Error> {
    validate_child(d, n)?;
    Ok(norm(d, Some(n))?.into_owned())
}
pub(crate) fn validate_child(d: &str, n: &str) -> Result<(), Error> {
    if bad(n.as_bytes()) {
        return Err(Error::InvalidPath {
            path: format!("{d}/{n}"),
        });
    }
    Ok(())
}
pub(crate) fn join_normalized_prefix(p: &str, n: &str) -> String {
    [p, "/", n].concat()
}
pub fn split(p: &str) -> Option<(&str, &str)> {
    let (a, b) = p.rsplit_once('/')?;
    (!b.is_empty()).then_some((if a.is_empty() { "/" } else { a }, b))
}
fn bad(b: &[u8]) -> bool {
    b.is_empty() || matches!(b, b"." | b"..") || b.iter().any(|&c| b"/\\\0".contains(&c))
}
fn norm<'a>(p: &'a str, sfx: Option<&str>) -> Result<Cow<'a, str>, Error> {
    let b = p.as_bytes();
    let mut clean = b == b"/" || (b.starts_with(b"/") && !b.ends_with(b"/"));
    for s in b.strip_prefix(b"/").unwrap_or(b).split(|&c| c == b'/') {
        if s.is_empty() {
            clean &= b == b"/";
        } else if bad(s) {
            return Err(Error::InvalidPath { path: p.into() });
        }
    }
    if clean {
        return Ok(sfx.map_or(Cow::Borrowed(p), |n| {
            Cow::Owned([p.trim_end_matches('/'), "/", n].concat())
        }));
    }
    let mut out = String::with_capacity(b.len() + sfx.map_or(1, |n| n.len() + 2));
    for s in p.split('/').filter(|s| !s.is_empty()).chain(sfx) {
        out.push('/');
        out.push_str(s);
    }
    Ok(Cow::Owned(if out.is_empty() { "/".into() } else { out }))
}
