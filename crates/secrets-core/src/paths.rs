//! Reversible secret-name ⇄ filename mapping for per-file stores.
//!
//! Secret names contain `/` and other path-unsafe characters, so they can't be
//! used as filenames directly. We percent-encode every byte outside the
//! conservative set `[A-Za-z0-9_-]` — note `.` is *not* in that set, so an
//! encoded name never contains a dot. That keeps a file extension (`.json`,
//! `.meta`, `.tmp`) an unambiguous marker the stores can filter on without ever
//! colliding with an encoded secret name.

/// Encode a secret name into a single safe filename component (no `.`, no `/`).
pub fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Inverse of [`encode`]. Returns `None` on malformed input (bad `%` escape or
/// non-UTF-8 result), so a stray file in the data dir can't crash a listing.
pub fn decode(enc: &str) -> Option<String> {
    let bytes = enc.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_path_unsafe_names() {
        for name in [
            "db/url",
            "api/key",
            "plain",
            "a.b.c",
            "weird %name/x",
            "münchen/k",
        ] {
            let enc = encode(name);
            assert!(!enc.contains('.'), "{enc} must not contain a dot");
            assert!(!enc.contains('/'), "{enc} must not contain a slash");
            assert_eq!(decode(&enc).as_deref(), Some(name));
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(decode("%2"), None);
        assert_eq!(decode("%ZZ"), None);
    }
}
