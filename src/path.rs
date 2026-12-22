//! OpenList paths are absolute, `/`-separated and compared byte for byte.
//!
//! Names are never decoded or case-folded, because OpenList passes them to
//! the storage provider unchanged and two spellings can name two files.

use std::borrow::Cow;

use crate::Error;

/// Returns `path` with exactly one `/` between components and a leading `/`.
///
/// # Errors
/// Rejects `.`, `..`, `\` and NUL. OpenList turns `\` into `/` before it
/// cleans a path, so `a\..\..` would climb out of the directory this client
/// believes it is addressing.
pub fn normalize(path: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(path.len() + 1);
    for part in path.split('/').filter(|part| !part.is_empty()) {
        check_name(part).map_err(|()| invalid(path))?;
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Like [`normalize`], borrowing `path` without allocating when it is already
/// normalized.
pub(crate) fn normalize_cow(path: &str) -> Result<Cow<'_, str>, Error> {
    if path == "/"
        || (path.starts_with('/')
            && !path.ends_with('/')
            && path[1..].split('/').all(|part| check_name(part).is_ok()))
    {
        return Ok(Cow::Borrowed(path));
    }
    normalize(path).map(Cow::Owned)
}

/// Joins one entry name from a listing to a normalized directory path.
///
/// # Errors
/// Rejects names that are empty, `.`, `..`, or contain `/`, `\` or NUL.
pub fn join(dir: &str, name: &str) -> Result<String, Error> {
    validate_child(dir, name)?;
    let mut out = String::with_capacity(dir.len() + name.len() + 2);
    for part in dir.split('/').filter(|part| !part.is_empty()) {
        check_name(part).map_err(|()| invalid(dir))?;
        out.push('/');
        out.push_str(part);
    }
    out.push('/');
    out.push_str(name);
    Ok(out)
}

/// Validates a child entry name against `dir` without allocating on success.
pub(crate) fn validate_child(dir: &str, name: &str) -> Result<(), Error> {
    check_name(name).map_err(|()| invalid(&format!("{dir}/{name}")))
}

/// Joins a validated name onto an already-normalized directory prefix
/// (`dir.trim_end_matches('/')`).
pub(crate) fn join_normalized_prefix(prefix: &str, name: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1 + name.len());
    out.push_str(prefix);
    out.push('/');
    out.push_str(name);
    out
}

/// Splits a normalized path into its parent directory and final name.
/// Returns `None` for the root.
pub fn split(path: &str) -> Option<(&str, &str)> {
    let (parent, name) = path.rsplit_once('/')?;
    if name.is_empty() {
        return None;
    }
    Some((if parent.is_empty() { "/" } else { parent }, name))
}

fn check_name(name: &str) -> Result<(), ()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        Err(())
    } else {
        Ok(())
    }
}

fn invalid(path: &str) -> Error {
    Error::InvalidPath {
        path: path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_collapses_separators_without_decoding() {
        assert_eq!(normalize("").unwrap(), "/");
        assert_eq!(normalize("//").unwrap(), "/");
        assert_eq!(normalize("a//b/").unwrap(), "/a/b");
        assert_eq!(normalize("/a/%2e%2e").unwrap(), "/a/%2e%2e");
    }

    #[test]
    fn normalize_rejects_dot_components_and_nul() {
        for path in ["/a/../b", "/a/./b", "..", "/a\0b", "/a\\b", "/w/..\\..\\x"] {
            assert!(normalize(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn valid_dot_like_names_are_accepted_and_invalid_dirs_rejected() {
        for name in ["...", ".hidden", "a.", "..b"] {
            assert_eq!(join("/dir", name).unwrap(), format!("/dir/{name}"));
            assert_eq!(
                normalize(&format!("/dir/{name}")).unwrap(),
                format!("/dir/{name}")
            );
            assert!(matches!(
                normalize_cow(&format!("/dir/{name}")).unwrap(),
                Cow::Borrowed(_)
            ));
        }
        assert!(join("/a/../b", "c").is_err());
        assert!(join("/a\\b", "c").is_err());
    }

    #[test]
    fn normalize_cow_borrows_normalized_paths_only() {
        assert!(matches!(normalize_cow("/").unwrap(), Cow::Borrowed("/")));
        assert!(matches!(
            normalize_cow("/a/b").unwrap(),
            Cow::Borrowed("/a/b")
        ));
        assert!(matches!(normalize_cow("").unwrap(), Cow::Owned(s) if s == "/"));
        assert!(matches!(normalize_cow("/a/").unwrap(), Cow::Owned(s) if s == "/a"));
        assert!(matches!(normalize_cow("a//b").unwrap(), Cow::Owned(s) if s == "/a/b"));
        assert!(normalize_cow("/a/../b").is_err());
    }

    #[test]
    fn join_validates_the_name() {
        assert_eq!(join("/", "a").unwrap(), "/a");
        assert_eq!(join("", "a").unwrap(), "/a");
        assert_eq!(join("/a/", "b c").unwrap(), "/a/b c");
        for name in ["", ".", "..", "x/y", "x\0", "..\\x"] {
            assert!(join("/a", name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn split_returns_parent_and_name() {
        assert_eq!(split("/a"), Some(("/", "a")));
        assert_eq!(split("/a/b"), Some(("/a", "b")));
        assert_eq!(split("/"), None);
    }
}
