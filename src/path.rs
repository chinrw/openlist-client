//! OpenList paths are absolute, `/`-separated, and compared byte for byte.

use std::borrow::Cow;
use crate::Error;

/// Returns `path` with a leading `/` and single `/` separators; rejects `.`, `..`, `\`, and NUL.
pub fn normalize(path: &str) -> Result<String, Error> { Ok(normalize_cow(path)?.into_owned()) }

pub(crate) fn normalize_cow(path: &str) -> Result<Cow<'_, str>, Error> {
    let Some(len) = scan(path.as_bytes()).map_err(|()| invalid(path))? else { return Ok(Cow::Borrowed(path)); };
    let mut out = String::with_capacity(len);
    for p in path.split('/').filter(|p| !p.is_empty()) { out.push('/'); out.push_str(p); }
    if out.is_empty() { out.push('/'); }
    Ok(Cow::Owned(out))
}

/// Joins one listing entry name to a directory path.
pub fn join(dir: &str, name: &str) -> Result<String, Error> {
    validate_child(dir, name)?;
    let dir = normalize_cow(dir)?;
    Ok(join_normalized_prefix(dir.trim_end_matches('/'), name))
}

#[inline]
pub(crate) fn validate_child(dir: &str, name: &str) -> Result<(), Error> {
    let b = name.as_bytes();
    if b.is_empty() || matches!(b, b"." | b"..") || b.iter().any(|&c| matches!(c, b'/' | b'\\' | 0)) {
        return Err(invalid(&format!("{dir}/{name}")));
    }
    Ok(())
}

pub(crate) fn join_normalized_prefix(prefix: &str, name: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1 + name.len());
    out.push_str(prefix); out.push('/'); out.push_str(name);
    out
}

/// Splits a normalized path into `(parent, name)`, returning `None` for the root.
pub fn split(path: &str) -> Option<(&str, &str)> {
    let (parent, name) = path.rsplit_once('/')?;
    (!name.is_empty()).then_some((if parent.is_empty() { "/" } else { parent }, name))
}

fn scan(b: &[u8]) -> Result<Option<usize>, ()> {
    if b == b"/" { return Ok(None); }
    let mut len = 0;
    for seg in b.split(|&c| c == b'/').filter(|s| !s.is_empty()) {
        if matches!(seg, b"." | b"..") || seg.iter().any(|&c| matches!(c, b'\\' | 0)) { return Err(()); }
        len += 1 + seg.len();
    }
    Ok(if len == 0 { Some(1) } else if b[0] == b'/' && len == b.len() { None } else { Some(len) })
}

#[cold] fn invalid(path: &str) -> Error { Error::InvalidPath { path: path.to_owned() } }
