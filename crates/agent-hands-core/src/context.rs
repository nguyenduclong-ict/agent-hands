//! get_project_context: everything a coding-agent client needs to
//! start work in a project, in one read-only call — instruction
//! files (global + project + nested AGENTS.md), skill/agent/command
//! metadata (lazy: name/description/path, bodies read on demand),
//! MCP servers visible at the cwd, and the environment.

use std::path::{Path, PathBuf};

const INSTRUCTION_CAP: usize = 32 * 1024;

fn read_capped(path: &Path) -> Option<(String, bool)> {
    let text = std::fs::read_to_string(path).ok()?;
    if text.len() > INSTRUCTION_CAP {
        let mut cut = INSTRUCTION_CAP;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        Some((text[..cut].to_string(), true))
    } else {
        Some((text, false))
    }
}

fn instruction(source: &str, path: &Path) -> Option<serde_json::Value> {
    let (content, truncated) = read_capped(path)?;
    Some(serde_json::json!({
        "source": source,
        "path": path.to_string_lossy(),
        "content": content,
        "truncated": truncated,
    }))
}

/// Minimal YAML frontmatter reader: `key: value` lines between ---
/// fences. Enough for name/description; no YAML dependency.
fn frontmatter(text: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return out;
    }
    for line in lines {
        if line.trim() == "---" {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            out.insert(
                key.trim().to_string(),
                value
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            );
        }
    }
    out
}

fn metadata_entry(path: &Path, scope: &str, fallback_name: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let fm = frontmatter(&text);
    let description = fm.get("description").cloned().unwrap_or_else(|| {
        text.lines()
            .find(|l| l.starts_with("# "))
            .map(|l| l.trim_start_matches("# ").trim().to_string())
            .unwrap_or_default()
    });
    serde_json::json!({
        "name": fm.get("name").cloned().unwrap_or_else(|| fallback_name.to_string()),
        "description": description,
        "path": path.to_string_lossy(),
        "scope": scope,
    })
}

/// Skills: `<base>/skills/<name>/SKILL.md`.
fn scan_skills(base: &Path, scope: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(base.join("skills")) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let skill = dir.join("SKILL.md");
        if skill.is_file() {
            let fallback = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push(metadata_entry(&skill, scope, &fallback));
        }
    }
    out
}

/// Agents/commands: `<base>/<kind>/*.md`.
fn scan_markdown(base: &Path, kind: &str, scope: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(base.join(kind)) else {
        return out;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|e| e == "md").unwrap_or(false))
        .collect();
    files.sort();
    for file in files {
        let fallback = file
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(metadata_entry(&file, scope, &fallback));
    }
    out
}

/// Project entries override global entries with the same name.
fn merge_metadata(
    global: Vec<serde_json::Value>,
    project: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let mut by_name: std::collections::HashMap<String, serde_json::Value> =
        std::collections::HashMap::new();
    for entry in global.into_iter().chain(project) {
        let name = entry["name"].as_str().unwrap_or("").to_string();
        by_name.insert(name, entry);
    }
    let mut out: Vec<serde_json::Value> = by_name.into_values().collect();
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    out
}

pub fn global_agents_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AGENT_HANDS_AGENTS_HOME")
        .or_else(|_| std::env::var("MUSE_DEVICE_AGENT_AGENTS_HOME"))
    {
        return PathBuf::from(dir);
    }
    dirs::home_dir().unwrap_or_default().join(".agents")
}

/// Build the context payload. `project_root` is the registered
/// project containing cwd (if any); `cwd` is the resolved work dir.
pub fn project_context(
    cwd: &Path,
    project_root: Option<&Path>,
    project_value: Option<serde_json::Value>,
    mcp_servers: Vec<serde_json::Value>,
    mcp_errors: Vec<String>,
    permission_mode: &str,
    device_name: &str,
) -> serde_json::Value {
    let global_dir = global_agents_dir();
    let mut instructions = Vec::new();
    if let Some(entry) = instruction("global", &global_dir.join("AGENTS.md")) {
        instructions.push(entry);
    }
    if let Some(root) = project_root {
        for name in ["AGENTS.md", "CLAUDE.md"] {
            if let Some(entry) = instruction("project", &root.join(name)) {
                instructions.push(entry);
            }
        }
        // Nested instruction files between project root and cwd.
        // Normalize both paths because Windows canonical paths may use
        // the \\?\ prefix while persisted project paths do not.
        let normalized_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let normalized_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        if let Ok(rel) = normalized_cwd.strip_prefix(&normalized_root) {
            let mut dir = normalized_root.clone();
            for part in rel.components() {
                dir.push(part);
                for name in ["AGENTS.md", "CLAUDE.md"] {
                    if let Some(entry) = instruction("nested", &dir.join(name)) {
                        instructions.push(entry);
                    }
                }
            }
        }
    }

    let project_agents = project_root.map(|r| r.join(".agents"));
    let skills = merge_metadata(
        scan_skills(&global_dir, "global"),
        project_agents
            .as_ref()
            .map(|d| scan_skills(d, "project"))
            .unwrap_or_default(),
    );
    let agents = merge_metadata(
        scan_markdown(&global_dir, "agents", "global"),
        project_agents
            .as_ref()
            .map(|d| scan_markdown(d, "agents", "project"))
            .unwrap_or_default(),
    );
    let commands = merge_metadata(
        scan_markdown(&global_dir, "commands", "global"),
        project_agents
            .as_ref()
            .map(|d| scan_markdown(d, "commands", "project"))
            .unwrap_or_default(),
    );

    serde_json::json!({
        "cwd": cwd.to_string_lossy(),
        "project": project_value,
        "instructions": instructions,
        "skills": skills,
        "agents": agents,
        "commands": commands,
        "mcp_servers": mcp_servers,
        "mcp_errors": mcp_errors,
        "environment": {
            "device_name": device_name,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "permission_mode": permission_mode,
            "shell": if cfg!(windows) { "cmd.exe" } else { "sh" },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontmatter_and_merge_override() {
        let fm = frontmatter("---\nname: demo\ndescription: \"Does things\"\n---\n# Demo\n");
        assert_eq!(fm["name"], "demo");
        assert_eq!(fm["description"], "Does things");
        let merged = merge_metadata(
            vec![serde_json::json!({"name":"a","scope":"global"})],
            vec![serde_json::json!({"name":"a","scope":"project"})],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["scope"], "project");
    }
}

const WORKSPACE_FILE_CAP: usize = 16 * 1024;
pub const WORKSPACE_JSON_CAP: usize = 56 * 1024;

fn read_capped_at(path: &Path, cap: usize) -> Option<(String, bool)> {
    let text = std::fs::read_to_string(path).ok()?;
    if text.len() > cap {
        let mut cut = cap;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        Some((text[..cut].to_string(), true))
    } else {
        Some((text, false))
    }
}

/// Skill index for a project root (global merged under project,
/// project wins on name clash). Bodies are never included.
pub fn skills_index(project_root: Option<&Path>) -> Vec<serde_json::Value> {
    let global_dir = global_agents_dir();
    merge_metadata(
        scan_skills(&global_dir, "global"),
        project_root
            .map(|r| scan_skills(&r.join(".agents"), "project"))
            .unwrap_or_default(),
    )
}

/// `list_skills`: skill index JSON within 56 KB; skills that do not
/// fit move into `omitted` (count), never silently dropped.
pub fn list_skills(cwd: &Path, project_root: Option<&Path>) -> serde_json::Value {
    let skills = skills_index(project_root);
    let mut kept: Vec<serde_json::Value> = Vec::new();
    let mut omitted = 0usize;
    let mut bytes = 0usize;
    for skill in skills.into_iter().take(200) {
        let size = skill.to_string().len();
        if bytes + size > WORKSPACE_JSON_CAP {
            omitted += 1;
            continue;
        }
        bytes += size;
        kept.push(skill);
    }
    let mut convention_files = Vec::new();
    for name in ["AGENTS.md", "CLAUDE.md"] {
        let path = cwd.join(name);
        if path.is_file() {
            convention_files.push(serde_json::json!({
                "name": name,
                "path": path.to_string_lossy(),
            }));
        }
    }
    serde_json::json!({
        "cwd": cwd.to_string_lossy(),
        "skills": kept,
        "omitted": omitted,
        "convention_files": convention_files,
    })
}

/// `workspace_context`: live workspace root + inlined AGENTS.md /
/// CLAUDE.md (16 KB each) + skill index, JSON within 56 KB. For
/// clients that cache initialize instructions (Gemini web).
pub fn workspace_context(cwd: &Path, project_root: Option<&Path>) -> serde_json::Value {
    let mut files = Vec::new();
    for name in ["AGENTS.md", "CLAUDE.md"] {
        let path = cwd.join(name);
        if let Some((content, truncated)) = read_capped_at(&path, WORKSPACE_FILE_CAP) {
            files.push(serde_json::json!({
                "name": name,
                "path": path.to_string_lossy(),
                "content": content,
                "truncated": truncated,
            }));
        }
    }
    // Global instructions ride along when they exist.
    let global_agents = global_agents_dir().join("AGENTS.md");
    if let Some((content, truncated)) = read_capped_at(&global_agents, WORKSPACE_FILE_CAP) {
        files.push(serde_json::json!({
            "name": "AGENTS.md",
            "path": global_agents.to_string_lossy(),
            "scope": "global",
            "content": content,
            "truncated": truncated,
        }));
    }
    let skills = list_skills(cwd, project_root);
    let mut out = serde_json::json!({
        "root": cwd.to_string_lossy(),
        "cwd": cwd.to_string_lossy(),
        "convention_files": files,
        "skills": skills["skills"].clone(),
        "omitted_skills": skills["omitted"].clone(),
    });
    // Enforce the 56 KB JSON cap by dropping skills from the tail.
    while out.to_string().len() > WORKSPACE_JSON_CAP {
        let Some(arr) = out["skills"].as_array_mut() else {
            break;
        };
        if arr.pop().is_none() {
            break;
        }
        let omitted = out["omitted_skills"].as_u64().unwrap_or(0) + 1;
        out["omitted_skills"] = serde_json::json!(omitted);
    }
    out
}
