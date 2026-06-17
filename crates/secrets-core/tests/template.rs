//! git clean/smudge round-trip: checkout fills secrets, commit restores
//! placeholders so plaintext never lands in the repo.

use secrets_core::template::{clean, smudge};

fn lookup(name: &str) -> Option<String> {
    match name {
        "host" => Some("db.example.com".to_string()),
        "pw" => Some("hunter2".to_string()),
        _ => None,
    }
}

#[test]
fn smudge_fills_known_placeholders() {
    let t = "url=https://{{secret:host}}/app pw={{secret:pw}}";
    assert_eq!(
        smudge(t, lookup),
        "url=https://db.example.com/app pw=hunter2"
    );
}

#[test]
fn smudge_leaves_unknown_and_unterminated_intact() {
    assert_eq!(smudge("{{secret:missing}}", lookup), "{{secret:missing}}");
    assert_eq!(smudge("tail {{secret:pw", lookup), "tail {{secret:pw");
}

#[test]
fn clean_smudge_round_trips() {
    let template = "url=https://{{secret:host}}/app\npw={{secret:pw}}\n";
    let materialized = smudge(template, lookup);
    assert!(!materialized.contains("{{secret:"));
    let secrets = [
        ("host".to_string(), "db.example.com".to_string()),
        ("pw".to_string(), "hunter2".to_string()),
    ];
    assert_eq!(clean(&materialized, &secrets), template);
}

#[test]
fn clean_prefers_longest_value() {
    // "abc" is a substring of "abcdef"; the longer value must win.
    let content = "x=abcdef y=abc";
    let secrets = [
        ("short".to_string(), "abc".to_string()),
        ("long".to_string(), "abcdef".to_string()),
    ];
    assert_eq!(
        clean(content, &secrets),
        "x={{secret:long}} y={{secret:short}}"
    );
}
