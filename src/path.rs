//! OpenList paths are absolute, `/`-separated, and compared byte for byte.

use crate::Error;
use std::borrow::Cow;

pub fn normalize(path: &str) -> Result<String, Error> {
    Ok(norm(path, None)?.into_owned())
}
pub(crate) fn normalize_cow(path: &str) -> Result<Cow<'_, str>, Error> {
    norm(path, None)
}
pub fn join(dir: &str, name: &str) -> Result<String, Error> {
    validate_child(dir, name)?;
    Ok(norm(dir, Some(name))?.into_owned())
}
pub(crate) fn validate_child(dir: &str, name: &str) -> Result<(), Error> {
    if bad_seg(name.as_bytes()) {
        return Err(Error::InvalidPath {
            path: format!("{dir}/{name}"),
        });
    }
    Ok(())
}
pub(crate) fn join_normalized_prefix(prefix: &str, name: &str) -> String {
    [prefix, "/", name].concat()
}
pub fn split(path: &str) -> Option<(&str, &str)> {
    let (p, n) = path.rsplit_once('/')?;
    (!n.is_empty()).then_some((if p.is_empty() { "/" } else { p }, n))
}
fn bad_seg(b: &[u8]) -> bool {
    b.is_empty() || matches!(b, b"." | b"..") || b.iter().any(|&c| matches!(c, b'/' | b'\\' | 0))
}
fn norm<'a>(path: &'a str, suffix: Option<&str>) -> Result<Cow<'a, str>, Error> {
    let b = path.as_bytes();
    if b == b"/"
        || (b.starts_with(b"/")
            && !b.ends_with(b"/")
            && b[1..].split(|&c| c == b'/').all(|s| !bad_seg(s)))
    {
        let p = path.trim_end_matches('/');
        return Ok(suffix.map_or(Cow::Borrowed(path), |n| Cow::Owned([p, "/", n].concat())));
    }
    let mut out = String::with_capacity(b.len() + suffix.map_or(1, |n| n.len() + 2));
    for p in path.split('/').filter(|p| !p.is_empty()).chain(suffix) {
        if bad_seg(p.as_bytes()) {
            return Err(Error::InvalidPath { path: path.into() });
        }
        out.push('/');
        out.push_str(p);
    }
    Ok(Cow::Owned(if out.is_empty() { "/".into() } else { out }))
}
