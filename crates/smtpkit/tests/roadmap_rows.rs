//! `ROADMAP.md` and the tests agree: every row names a test that exists, an `[open]` row an ignored one and an `[ok]`
//! row one that runs.

use std::path::Path;

/// Whether the test `name` of `source` is ignored, or `None` when there is no such test.
fn is_ignored(source: &str, name: &str) -> Option<bool> {
    let needle = format!("fn {name}()");
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let at = lines.iter().position(|l| l.starts_with(&needle))?;
    let attributes: Vec<&str> = lines[..at]
        .iter()
        .rev()
        .take_while(|l| l.starts_with("#["))
        .copied()
        .collect();
    if !attributes.contains(&"#[test]") {
        return None;
    }
    Some(attributes.iter().any(|a| a.starts_with("#[ignore")))
}

#[test]
fn every_row_names_a_test_in_the_matching_state() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let roadmap = std::fs::read_to_string(root.join("ROADMAP.md")).expect("ROADMAP.md");
    let mut rows = 0;
    for line in roadmap.lines().filter(|l| l.starts_with("| [")) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        assert_eq!(cells.len(), 4, "four cells: {line}");
        let want_ignored = match cells[0] {
            "[ok]" => false,
            "[open]" => true,
            other => panic!("unknown status {other}: {line}"),
        };
        let test = cells[3].trim_matches('`');
        let (file, name) = test.split_once("::").expect("file::test");
        let source = std::fs::read_to_string(root.join(file)).expect(file);
        assert_eq!(
            is_ignored(&source, name),
            Some(want_ignored),
            "{test}: {line}"
        );
        rows += 1;
    }
    assert!(rows > 0, "no rows were read");
}
