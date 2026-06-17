//! git clean/smudge templating (Phase 10, RESEARCH §7). A file is committed with
//! `{{secret:NAME}}` placeholders; on checkout **smudge** fills real values, on
//! commit **clean** restores the placeholders — so plaintext is never committed.
//!
//! These are pure string transforms; the CLI wires them to the daemon as a git
//! filter. The FSKit "magic mount" remains a deferred research spike.

const OPEN: &str = "{{secret:";
const CLOSE: &str = "}}";

/// Replace each `{{secret:NAME}}` with `lookup(NAME)`. Unknown names (lookup
/// returns `None`) are left intact, so a missing secret never silently blanks.
pub fn smudge(template: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find(OPEN) {
        out.push_str(&rest[..start]);
        let after = &rest[start + OPEN.len()..];
        match after.find(CLOSE) {
            Some(end) => {
                let name = &after[..end];
                match lookup(name) {
                    Some(value) => out.push_str(&value),
                    None => {
                        out.push_str(OPEN);
                        out.push_str(name);
                        out.push_str(CLOSE);
                    }
                }
                rest = &after[end + CLOSE.len()..];
            }
            None => {
                // Unterminated placeholder — emit verbatim and stop.
                out.push_str(&rest[start..]);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Inverse of [`smudge`]: replace each known secret *value* with its
/// `{{secret:NAME}}` placeholder. Longest values first, so a value that is a
/// substring of another doesn't clobber it.
pub fn clean(content: &str, secrets: &[(String, String)]) -> String {
    let mut pairs: Vec<&(String, String)> = secrets.iter().filter(|(_, v)| !v.is_empty()).collect();
    pairs.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    let mut out = content.to_string();
    for (name, value) in pairs {
        out = out.replace(value.as_str(), &format!("{OPEN}{name}{CLOSE}"));
    }
    out
}
