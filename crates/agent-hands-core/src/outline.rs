//! `code_outline`: deterministic structural outline of a file or
//! directory tree (no LLM, no tree-sitter). Line/regex scanners per
//! language extract declarations with 1-based line ranges so a client
//! can locate symbols before reading whole files.

use std::path::{Path, PathBuf};

pub const OUTPUT_CAP: usize = 48 * 1024;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: [&str; 12] = [
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".next",
    ".venv",
    "__pycache__",
    ".agents",
    "screenshots",
    ".tmp",
];

fn language_of(path: &Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("rs") => Some("rust"),
        Some("ts") | Some("tsx") => Some("typescript"),
        Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => Some("javascript"),
        Some("py") => Some("python"),
        Some("go") => Some("go"),
        Some("c") | Some("h") => Some("c"),
        Some("cpp") | Some("cc") | Some("cxx") | Some("hpp") | Some("hh") => Some("cpp"),
        Some("java") => Some("java"),
        Some("kt") | Some("kts") => Some("kotlin"),
        Some("cs") => Some("csharp"),
        Some("swift") => Some("swift"),
        Some("rb") => Some("ruby"),
        Some("php") => Some("php"),
        Some("sh") | Some("bash") | Some("zsh") => Some("shell"),
        Some("md") | Some("markdown") => Some("markdown"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct Symbol {
    kind: &'static str,
    name: String,
    signature: String,
    start: usize,
    end: usize,
    public: bool,
}

/// Find the closing line of a brace block starting at `start`
/// (0-based) by naive brace counting outside strings/comments.
/// Good enough for an outline; not a parser.
fn brace_block_end(lines: &[&str], start: usize) -> usize {
    let mut depth: i32 = 0;
    let mut seen_open = false;
    for (i, line) in lines.iter().enumerate().skip(start) {
        let mut in_str: Option<char> = None;
        let mut prev = '\0';
        for ch in line.chars() {
            match in_str {
                Some(q) => {
                    if ch == q && prev != '\\' {
                        in_str = None;
                    }
                }
                None => match ch {
                    '"' | '\'' | '`' => in_str = Some(ch),
                    '{' => {
                        depth += 1;
                        seen_open = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                },
            }
            prev = ch;
        }
        if seen_open && depth <= 0 {
            return i + 1;
        }
        if !seen_open && i > start + 3 {
            return start + 1;
        }
    }
    lines.len()
}

/// End line of an indented block (Python/Ruby-ish) starting at
/// `start` (0-based) with the given indent width.
fn indent_block_end(lines: &[&str], start: usize, indent: usize) -> usize {
    let mut end = start + 1;
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        if line.trim().is_empty() {
            continue;
        }
        let line_indent = line.len() - line.trim_start().len();
        if line_indent <= indent {
            break;
        }
        end = i + 1;
    }
    end
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn first_word_after<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(keyword)?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(&rest[..end])
    }
}

fn signature_of(line: &str) -> String {
    let sig = line.trim().trim_end_matches('{').trim();
    sig.chars().take(160).collect()
}

fn scan_file(path: &Path, include_private: bool) -> Option<serde_json::Value> {
    let language = language_of(path)?;
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut in_fence = false;

    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let push = |symbols: &mut Vec<Symbol>,
                    kind: &'static str,
                    name: &str,
                    public: bool,
                    end: usize| {
            if public || include_private {
                symbols.push(Symbol {
                    kind,
                    name: name.to_string(),
                    signature: signature_of(raw),
                    start: i + 1,
                    end,
                    public,
                });
            }
        };
        match language {
            "markdown" => {
                if line.starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                if line.starts_with('#') {
                    let level = line.chars().take_while(|c| *c == '#').count();
                    if level <= 6 && line[level..].starts_with(' ') {
                        let name = line[level..].trim();
                        // Heading range: until the next heading.
                        let mut end = lines.len();
                        for (j, next) in lines.iter().enumerate().skip(i + 1) {
                            if next.trim_start().starts_with('#') {
                                end = j;
                                break;
                            }
                        }
                        push(&mut symbols, "heading", name, true, end.max(i + 1));
                    }
                }
            }
            "rust" => {
                let public = line.starts_with("pub ") || line.starts_with("pub(");
                let body = line
                    .strip_prefix("pub ")
                    .or_else(|| {
                        line.strip_prefix("pub(")
                            .and_then(|r| r.split_once(')').map(|(_, rest)| rest.trim_start()))
                    })
                    .unwrap_or(line);
                let body = body
                    .strip_prefix("async ")
                    .or_else(|| body.strip_prefix("unsafe "))
                    .or_else(|| body.strip_prefix("const "))
                    .unwrap_or(body);
                let body = body.strip_prefix("async ").unwrap_or(body);
                for (kw, kind) in [
                    ("fn ", "fn"),
                    ("struct ", "struct"),
                    ("enum ", "enum"),
                    ("trait ", "trait"),
                    ("impl ", "impl"),
                    ("mod ", "mod"),
                    ("type ", "type"),
                    ("const ", "const"),
                    ("static ", "static"),
                ] {
                    if let Some(name) = first_word_after(body, kw) {
                        let end = if matches!(kind, "fn" | "impl" | "trait" | "mod") {
                            brace_block_end(&lines, i)
                        } else {
                            i + 1
                        };
                        push(&mut symbols, kind, name, public, end);
                        break;
                    }
                }
            }
            "python" => {
                for (kw, kind) in [("def ", "fn"), ("async def ", "fn"), ("class ", "class")] {
                    if let Some(name) = first_word_after(line, kw) {
                        let public = !name.starts_with('_');
                        let end = indent_block_end(&lines, i, indent_of(raw));
                        push(&mut symbols, kind, name, public, end);
                        break;
                    }
                }
            }
            "go" => {
                if let Some(rest) = line.strip_prefix("func ") {
                    let rest = rest.trim_start();
                    // Method: func (r *T) Name(...)
                    let name_part = if rest.starts_with('(') {
                        rest.split_once(')')
                            .map(|(_, r)| r.trim_start())
                            .unwrap_or("")
                    } else {
                        rest
                    };
                    if let Some(name) = first_word_after(name_part, "") {
                        let public = name.chars().next().is_some_and(|c| c.is_uppercase());
                        push(&mut symbols, "fn", name, public, brace_block_end(&lines, i));
                    }
                } else if let Some(rest) = line.strip_prefix("type ") {
                    if let Some(name) = first_word_after(rest.trim_start(), "") {
                        let public = name.chars().next().is_some_and(|c| c.is_uppercase());
                        let kind = if rest.contains(" struct") {
                            "struct"
                        } else if rest.contains(" interface") {
                            "interface"
                        } else {
                            "type"
                        };
                        push(&mut symbols, kind, name, public, brace_block_end(&lines, i));
                    }
                }
            }
            "typescript" | "javascript" => {
                let exported = line.starts_with("export ");
                let body = line
                    .strip_prefix("export default ")
                    .or_else(|| line.strip_prefix("export "))
                    .unwrap_or(line);
                let body = body.strip_prefix("async ").unwrap_or(body);
                let mut matched = false;
                for (kw, kind) in [
                    ("function ", "fn"),
                    ("class ", "class"),
                    ("interface ", "interface"),
                    ("enum ", "enum"),
                    ("type ", "type"),
                ] {
                    if let Some(name) = first_word_after(body, kw) {
                        push(
                            &mut symbols,
                            kind,
                            name,
                            exported,
                            brace_block_end(&lines, i),
                        );
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    for kw in ["const ", "let ", "var "] {
                        if let Some(name) = first_word_after(body, kw) {
                            if body.contains("=>") || body.contains("function") {
                                push(
                                    &mut symbols,
                                    "fn",
                                    name,
                                    exported,
                                    brace_block_end(&lines, i),
                                );
                            }
                            break;
                        }
                    }
                }
            }
            "ruby" => {
                for (kw, kind) in [("def ", "fn"), ("class ", "class"), ("module ", "module")] {
                    if let Some(name) = first_word_after(line, kw) {
                        let end = indent_block_end(&lines, i, indent_of(raw));
                        push(&mut symbols, kind, name, true, end);
                        break;
                    }
                }
            }
            "php" => {
                let body = line
                    .strip_prefix("public ")
                    .or_else(|| line.strip_prefix("private "))
                    .or_else(|| line.strip_prefix("protected "))
                    .or_else(|| line.strip_prefix("static "))
                    .unwrap_or(line);
                let body = body.strip_prefix("static ").unwrap_or(body);
                let public = !line.starts_with("private");
                for (kw, kind) in [
                    ("function ", "fn"),
                    ("class ", "class"),
                    ("interface ", "interface"),
                    ("trait ", "trait"),
                ] {
                    if let Some(name) = first_word_after(body, kw) {
                        push(&mut symbols, kind, name, public, brace_block_end(&lines, i));
                        break;
                    }
                }
            }
            "shell" => {
                let name = line
                    .strip_prefix("function ")
                    .and_then(|r| first_word_after(r.trim_start(), ""))
                    .or_else(|| {
                        let head = line.split('(').next().unwrap_or("");
                        if line.contains("()") && !head.contains(' ') && !head.is_empty() {
                            Some(head.trim())
                        } else {
                            None
                        }
                    });
                if let Some(name) = name {
                    push(
                        &mut symbols,
                        "fn",
                        name,
                        !name.starts_with('_'),
                        brace_block_end(&lines, i),
                    );
                }
            }
            // C/C++/Java/Kotlin/C#/Swift: declaration heuristics.
            _ => {
                let public = line.starts_with("public")
                    || line.starts_with("export")
                    || !line.starts_with("private");
                let mut matched = false;
                for kw in [
                    "class ",
                    "interface ",
                    "struct ",
                    "enum ",
                    "trait ",
                    "object ",
                ] {
                    if let Some(pos) = line.find(kw) {
                        // Only at declaration position (start or after modifiers).
                        let before = &line[..pos];
                        if before.split_whitespace().all(|w| {
                            matches!(
                                w,
                                "public"
                                    | "private"
                                    | "protected"
                                    | "static"
                                    | "final"
                                    | "abstract"
                                    | "sealed"
                                    | "open"
                                    | "data"
                                    | "internal"
                                    | "export"
                                    | "partial"
                                    | "readonly"
                                    | "ref"
                            )
                        }) {
                            if let Some(name) = first_word_after(&line[pos..], kw) {
                                let kind = kw.trim();
                                let kind: &'static str = match kind {
                                    "class" => "class",
                                    "interface" => "interface",
                                    "struct" => "struct",
                                    "enum" => "enum",
                                    "trait" => "trait",
                                    _ => "object",
                                };
                                push(&mut symbols, kind, name, public, brace_block_end(&lines, i));
                                matched = true;
                            }
                        }
                        break;
                    }
                }
                if !matched && line.contains('(') && line.ends_with('{') {
                    // Function/method definition: name before '('.
                    let head = line.split('(').next().unwrap_or("").trim();
                    let name = head.split_whitespace().last().unwrap_or("");
                    let name = name.trim_start_matches('*').trim_start_matches('&');
                    if !name.is_empty()
                        && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                        && !matches!(
                            name,
                            "if" | "for" | "while" | "switch" | "catch" | "return" | "sizeof"
                        )
                        && head.contains(' ')
                    {
                        push(&mut symbols, "fn", name, public, brace_block_end(&lines, i));
                    }
                }
            }
        }
    }

    Some(serde_json::json!({
        "path": path.to_string_lossy(),
        "language": language,
        "lines": lines.len(),
        "symbols": symbols.iter().map(|s| serde_json::json!({
            "kind": s.kind,
            "name": s.name,
            "signature": s.signature,
            "start_line": s.start,
            "end_line": s.end,
            "public": s.public,
        })).collect::<Vec<_>>(),
    }))
}

/// Outline a file or directory. `root` must already be resolved
/// inside allowed roots by the caller; directory walks re-check
/// blocked paths per entry.
pub fn code_outline(
    root: &Path,
    max_depth: usize,
    max_files: usize,
    include_private: bool,
) -> Result<serde_json::Value, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut omitted_files = 0usize;
    if root.is_file() {
        files.push(root.to_path_buf());
    } else if root.is_dir() {
        for entry in walkdir::WalkDir::new(root)
            .max_depth(max_depth)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                !(e.file_type().is_dir()
                    && e.file_name()
                        .to_str()
                        .map(|n| SKIP_DIRS.contains(&n))
                        .unwrap_or(false))
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            if crate::guard::is_blocked_path(entry.path()) {
                continue;
            }
            if language_of(entry.path()).is_none() {
                continue;
            }
            if files.len() >= max_files {
                omitted_files += 1;
                continue;
            }
            files.push(entry.path().to_path_buf());
        }
    } else {
        return Err(format!("Path does not exist: {}", root.display()));
    }

    let mut outlines = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated = false;
    for file in &files {
        if let Some(outline) = scan_file(file, include_private) {
            total_bytes += outline.to_string().len();
            if total_bytes > OUTPUT_CAP {
                truncated = true;
                omitted_files += 1;
                continue;
            }
            outlines.push(outline);
        }
    }
    Ok(serde_json::json!({
        "root": root.to_string_lossy(),
        "files": outlines,
        "file_count": outlines.len(),
        "omitted_files": omitted_files,
        "truncated": truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outlines_rust_python_markdown() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lib.rs"),
            "pub fn alpha() {\n    1;\n}\nfn beta() {}\npub struct Thing {\n    x: i32,\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("app.py"),
            "class Greeter:\n    def hello(self):\n        return 1\n\ndef _hidden():\n    pass\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("README.md"),
            "# Title\n\n```\n# not a heading\n```\n\n## Section\ntext\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        std::fs::write(
            dir.path().join("node_modules/x.js"),
            "export function nope() {}",
        )
        .unwrap();

        let out = code_outline(dir.path(), 4, 80, false).unwrap();
        let text = out.to_string();
        assert!(text.contains("alpha"), "{text}");
        assert!(!text.contains("beta"), "private fn hidden: {text}");
        assert!(text.contains("Thing"), "{text}");
        assert!(text.contains("Greeter"), "{text}");
        assert!(!text.contains("_hidden"), "{text}");
        assert!(text.contains("Title") && text.contains("Section"), "{text}");
        assert!(!text.contains("not a heading"), "{text}");
        assert!(!text.contains("nope"), "node_modules skipped: {text}");

        let with_private = code_outline(dir.path(), 4, 80, true).unwrap();
        assert!(with_private.to_string().contains("beta"));

        // Single file + line ranges.
        let one = code_outline(&dir.path().join("lib.rs"), 4, 80, true).unwrap();
        let symbols = one["files"][0]["symbols"].as_array().unwrap();
        let alpha = symbols.iter().find(|s| s["name"] == "alpha").unwrap();
        assert_eq!(alpha["start_line"], 1);
        assert_eq!(alpha["end_line"], 3);
    }
}
