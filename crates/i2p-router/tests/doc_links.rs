//! Documentation link check.
//!
//! The check fails the test suite when a relative Markdown link in the repository's
//! documentation points at a file that does not exist; absolute URLs, as well as
//! anchors that remain inside the same page, are passed over, so that only the
//! in-tree links are examined.
//!
//! The scan is intentionally dependency-free: it walks the Markdown files of
//! the workspace root, `docs/` and the crate-level SSU2 notes, tracking fenced
//! code blocks and inline code spans so that examples are never mistaken for
//! links.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The directories whose Markdown files are scanned, each one named relative to the workspace root.
const ROOTS: &[&str] = &["docs", "crates/i2p-transport-ssu2/docs"];

fn workspace_root() -> PathBuf {
    // The manifest lives in `<root>/crates/i2p-router`, so the workspace root
    // rests two levels above it, found by climbing twice from where the crate
    // makes its home.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

fn collect_markdown(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_markdown(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
}

/// The relative link targets of one Markdown document, gathered in the order
/// in which the file offers them.
///
/// The parser recognises both `[text](target)` and `[text](<target>)`, while
/// fenced code blocks, inline code spans, absolute URLs and pure anchors are
/// quietly left aside.
fn relative_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_fence = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        // Inline code spans are dropped first, so that a `[x](y)` written as a prose
        // example is never mistaken for a link.
        let mut prose = String::with_capacity(line.len());
        let mut in_code = false;
        for ch in line.chars() {
            if ch == '`' {
                in_code = !in_code;
                continue;
            }
            if !in_code {
                prose.push(ch);
            }
        }
        let mut rest = prose.as_str();
        while let Some(open) = rest.find("](") {
            let after = &rest[open + 2..];
            let Some(close) = after.find(')') else { break };
            let raw = after[..close].trim();
            rest = &after[close + 1..];
            let raw = raw.strip_prefix('<').and_then(|r| r.strip_suffix('>')).unwrap_or(raw);
            // The title, as in `path "title"`, and the anchor, as in `path#frag`, are
            // split away before the path itself is judged.
            let target = raw.split_whitespace().next().unwrap_or("");
            let target = target.split('#').next().unwrap_or("");
            if target.is_empty()
                || target.starts_with('#')
                || target.contains("://")
                || target.starts_with("mailto:")
                || target.starts_with('/')
            {
                continue;
            }
            out.push(target.to_string());
        }
    }
    out
}

#[test]
fn relative_doc_links_resolve() {
    let root = workspace_root();
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in ROOTS {
        collect_markdown(&root.join(dir), &mut files);
    }
    for name in ["README.md", "CHANGELOG.md", "CONTRIBUTING.md", "task_progress.md"] {
        let p = root.join(name);
        if p.exists() {
            files.push(p);
        }
    }
    // The RFC documents resting at the workspace root, gathered in whatever order
    // the directory chooses to present them.
    for entry in std::fs::read_dir(&root).unwrap().flatten() {
        let path = entry.path();
        let is_rfc = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with("rfc_") && n.ends_with(".md"))
            .unwrap_or(false);
        if is_rfc {
            files.push(path);
        }
    }
    assert!(!files.is_empty(), "no Markdown files found under {root:?}");

    let mut missing: BTreeSet<String> = BTreeSet::new();
    let mut checked = 0usize;
    for file in &files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let dir = file.parent().unwrap_or(&root);
        for target in relative_links(&text) {
            checked += 1;
            if !dir.join(&target).exists() {
                missing.insert(format!(
                    "{}: {}",
                    file.strip_prefix(&root).unwrap_or(file).display(),
                    target
                ));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "{} of {checked} relative doc links point at missing files:\n{}",
        missing.len(),
        missing.into_iter().collect::<Vec<_>>().join("\n")
    );
    assert!(checked > 20, "suspiciously few links checked ({checked})");
}

#[test]
fn links_parser_ignores_code_and_urls() {
    let md = "\
See [a](docs/a.md) and [b](<docs/b.md>).
Inline `[c](missing.md)` is code.
```
[d](in-fence.md)
```
Absolute [e](https://example.com/x.md) and anchor [f](#section) are skipped.
Title form [g](docs/g.md \"title\").
";
    assert_eq!(
        relative_links(md),
        vec![
            "docs/a.md".to_string(),
            "docs/b.md".to_string(),
            "docs/g.md".to_string(),
        ]
    );
}
