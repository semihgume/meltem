//! Golden plans: each `tests/golden/*.txt` file names a strategy and an input
//! and lists the expected plan. Run with `UPDATE_GOLDEN=1` to rewrite the
//! expected part after an intended change, then review the diff.

use std::fs;
use std::path::{Path, PathBuf};

use meltem_strategy::{compile, parse_short};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../meltem-proto/testdata/client-hello")
}

/// `text:` inputs use `\r` and `\n` escapes; anything else is a file in the
/// ClientHello corpus.
fn load_input(spec: &str) -> Vec<u8> {
    match spec.strip_prefix("text:") {
        Some(text) => text.replace("\\r", "\r").replace("\\n", "\n").into_bytes(),
        None => fs::read(corpus_dir().join(spec)).unwrap_or_else(|e| panic!("{spec}: {e}")),
    }
}

#[test]
fn golden_plans() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no golden files in {}", dir.display());

    let mut failures = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        let header: String =
            text.lines()
                .take_while(|l| l.starts_with('#'))
                .fold(String::new(), |mut h, l| {
                    h.push_str(l);
                    h.push('\n');
                    h
                });
        let field = |name: &str| {
            header
                .lines()
                .find_map(|l| l.strip_prefix(&format!("# {name}: ")))
                .unwrap_or_else(|| panic!("{}: missing `# {name}:`", path.display()))
                .to_owned()
        };
        let ops = parse_short(&field("strategy")).unwrap();
        let input = load_input(&field("input"));
        let plan = compile(&ops, &input);
        plan.validate()
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let got = plan.listing();
        let want = &text[header.len()..];
        if update {
            fs::write(&path, format!("{header}{got}")).unwrap();
        } else if got != want {
            failures.push(format!(
                "{}:\n--- want\n{want}--- got\n{got}",
                path.display()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
