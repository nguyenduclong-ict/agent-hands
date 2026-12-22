//! Project registry: the project folders explicitly registered by the
//! owner. Folders are only ever listed because they were registered —
//! nothing is discovered automatically, so what the UI shows and what
//! `list_projects` returns is exactly the registered set. A project is
//! the unit a coding-agent client works in (cwd); allowed_roots remain
//! the security boundary underneath and still govern plain-path access.

use crate::config::{Config, PermissionMode, Project, SandboxMode};
use std::path::{Path, PathBuf};

pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "project".into()
    } else {
        slug
    }
}

pub fn unique_id(base: &str, existing: &[Project]) -> String {
    if !existing.iter().any(|p| p.id == base) {
        return base.to_string();
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|p| p.id == candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Names of MCP servers declared in `<project>/.agents/mcp.json`.
/// Only names are read out — env values never leave the device.
pub fn mcp_server_names(project_path: &Path) -> Vec<String> {
    let file = project_path.join(".agents").join("mcp.json");
    let Ok(text) = std::fs::read_to_string(&file) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let servers = value
        .get("mcpServers")
        .or_else(|| value.get("servers"))
        .and_then(|v| v.as_object());
    match servers {
        Some(map) => {
            let mut names: Vec<String> = map.keys().cloned().collect();
            names.sort();
            names
        }
        None => Vec::new(),
    }
}

/// Safe, review-oriented MCP metadata for the project trust confirmation.
/// Never expose command arguments, full executable paths, URLs, headers or
/// environment values in the desktop UI.
pub fn mcp_server_details(project_path: &Path) -> Vec<serde_json::Value> {
    let file = project_path.join(".agents").join("mcp.json");
    let (servers, _) = crate::mcp_client::parse_config_file(&file, "project");
    let mut details: Vec<serde_json::Value> = servers
        .into_iter()
        .map(|server| {
            let command = if server.url.is_none() {
                Path::new(&server.command)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            } else {
                None
            };
            serde_json::json!({
                "name": server.name,
                "transport": if server.url.is_some() { "http" } else { "stdio" },
                "command": command
            })
        })
        .collect();
    details.sort_by(|left, right| {
        left["name"]
            .as_str()
            .unwrap_or("")
            .cmp(right["name"].as_str().unwrap_or(""))
    });
    details
}

fn git_branch(project_path: &Path) -> Option<String> {
    let git = project_path.join(".git");
    let head = if git.is_dir() {
        std::fs::read_to_string(git.join("HEAD")).ok()?
    } else {
        // Worktree/submodule: .git is a file pointing at the real dir.
        let pointer = std::fs::read_to_string(&git).ok()?;
        let dir = pointer.trim().strip_prefix("gitdir:")?.trim();
        let dir = if Path::new(dir).is_absolute() {
            PathBuf::from(dir)
        } else {
            project_path.join(dir)
        };
        std::fs::read_to_string(dir.join("HEAD")).ok()?
    };
    let head = head.trim();
    Some(
        head.strip_prefix("ref: refs/heads/")
            .unwrap_or(head)
            .to_string(),
    )
}

/// Windows canonicalize() returns verbatim paths (\\?\C:\...). Strip
/// the prefix for storage/display; the plain path is equivalent.
pub fn display_path(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_string()
}

/// A project override replaces the global mode for that project.
/// An absent override inherits the global permission mode.
pub fn effective_project_permission(
    global_mode: PermissionMode,
    permission_override: Option<PermissionMode>,
) -> PermissionMode {
    permission_override.unwrap_or(global_mode)
}

pub fn effective_project_sandbox(
    global_mode: SandboxMode,
    sandbox_override: Option<SandboxMode>,
) -> SandboxMode {
    sandbox_override.unwrap_or(global_mode)
}

/// Resolve the effective mode for a request cwd. Unregistered folders
/// inherit the global mode; the most specific registered project wins.
pub fn effective_permission_mode(cfg: &Config, cwd: Option<&Path>) -> PermissionMode {
    let override_mode = cwd
        .and_then(|cwd| project_for_cwd(cfg, cwd))
        .and_then(|project| project.permission_override);
    effective_project_permission(cfg.permission_mode, override_mode)
}

pub fn project_value(
    project: &Project,
    registered: bool,
    global_ceiling: PermissionMode,
    global_sandbox: SandboxMode,
) -> serde_json::Value {
    let path = Path::new(&project.path);
    serde_json::json!({
        "id": project.id,
        "name": project.name,
        "path": display_path(&project.path),
        "registered": registered,
        "trusted": registered && project.trusted,
        "exists": path.is_dir(),
        "git_branch": git_branch(path),
        "has_agents_md": path.join("AGENTS.md").is_file(),
        "has_mcp_config": path.join(".agents").join("mcp.json").is_file(),
        "mcp_servers": mcp_server_names(path),
        "mcp_server_details": mcp_server_details(path),
        "mcp_config_changed": project.trusted && crate::mcp_client::config_file_hash(
            &path.join(".agents").join("mcp.json"),
        ) != project.trusted_config_hash,
        "added_at": project.added_at,
        "last_opened_at": project.last_opened_at,
        "permission_override": project.permission_override.map(|mode| mode.as_str()).unwrap_or("inherit"),
        "effective_permission_mode": effective_project_permission(global_ceiling, project.permission_override).as_str(),
        "sandbox_override": project.sandbox_override.map(|mode| mode.as_str()).unwrap_or("inherit"),
        "effective_sandbox_mode": effective_project_sandbox(global_sandbox, project.sandbox_override).as_str(),
    })
}

/// The registered projects only. Folders are never discovered
/// automatically: adding a folder registers exactly that folder, and
/// its subfolders stay off the list unless registered on their own.
/// Access to an unregistered path is still governed by allowed_roots.
pub fn list_projects(cfg: &Config) -> serde_json::Value {
    let out: Vec<serde_json::Value> = cfg
        .projects
        .iter()
        .map(|p| project_value(p, true, cfg.permission_mode, cfg.sandbox_mode))
        .collect();
    serde_json::json!({
        "projects": out,
        "allowed_roots": cfg.allowed_roots,
        "default_project_id": cfg.default_project_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_unique_id() {
        assert_eq!(slugify("Video Tools!"), "video-tools");
        assert_eq!(slugify("---"), "project");
        let existing = vec![Project {
            id: "app".into(),
            name: "app".into(),
            path: "/tmp/app".into(),
            trusted: false,
            trusted_config_hash: None,
            added_at: String::new(),
            last_opened_at: None,
            permission_override: None,
            sandbox_override: None,
        }];
        assert_eq!(unique_id("app", &existing), "app-2");
        assert_eq!(unique_id("other", &existing), "other");
    }

    #[test]
    fn project_permission_override_replaces_global_and_nested_projects_are_specific() {
        assert_eq!(
            effective_project_permission(PermissionMode::Normal, Some(PermissionMode::Full)),
            PermissionMode::Full
        );
        assert_eq!(
            effective_project_permission(PermissionMode::Full, Some(PermissionMode::Normal)),
            PermissionMode::Normal
        );
        assert_eq!(
            effective_project_permission(PermissionMode::ReadOnly, Some(PermissionMode::Full)),
            PermissionMode::Full
        );
        assert_eq!(
            effective_project_permission(PermissionMode::Full, Some(PermissionMode::ReadOnly)),
            PermissionMode::ReadOnly
        );
        assert_eq!(
            effective_project_permission(PermissionMode::Full, None),
            PermissionMode::Full
        );

        let root = tempfile::tempdir().unwrap();
        let outer = root.path().join("outer");
        let inner = outer.join("inner");
        let cwd = inner.join("src");
        std::fs::create_dir_all(&cwd).unwrap();
        let mut cfg = Config::default();
        cfg.permission_mode = PermissionMode::Full;
        cfg.projects = vec![
            Project {
                id: "outer".into(),
                name: "outer".into(),
                path: outer.to_string_lossy().into_owned(),
                trusted: false,
                trusted_config_hash: None,
                added_at: String::new(),
                last_opened_at: None,
                permission_override: Some(PermissionMode::ReadOnly),
                sandbox_override: None,
            },
            Project {
                id: "inner".into(),
                name: "inner".into(),
                path: inner.to_string_lossy().into_owned(),
                trusted: false,
                trusted_config_hash: None,
                added_at: String::new(),
                last_opened_at: None,
                permission_override: Some(PermissionMode::Normal),
                sandbox_override: None,
            },
        ];
        assert_eq!(
            effective_permission_mode(&cfg, Some(&cwd)),
            PermissionMode::Normal
        );
    }

    fn registered_project(id: &str, path: &Path) -> Project {
        Project {
            id: id.into(),
            name: id.into(),
            path: path.to_string_lossy().into_owned(),
            trusted: false,
            trusted_config_hash: None,
            added_at: String::new(),
            last_opened_at: None,
            permission_override: None,
            sandbox_override: None,
        }
    }

    #[test]
    fn mcp_names_without_env() {
        let root = tempfile::tempdir().unwrap();
        let proj = root.path().join("my-app");
        std::fs::create_dir_all(proj.join(".agents")).unwrap();
        std::fs::write(proj.join("AGENTS.md"), "# rules").unwrap();
        std::fs::write(
            proj.join(".agents").join("mcp.json"),
            r#"{"mcpServers":{"db":{"command":"C:\\Tools\\private-mcp.exe","args":["--token","ARG_SECRET"],"env":{"PRIVATE_TOKEN":"ENV_SECRET"}},"remote":{"url":"https://mcp.example/path?secret=URL_SECRET","headers":{"Authorization":"BEARER_SECRET"}}}}"#,
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.allowed_roots = vec![root.path().to_string_lossy().into_owned()];
        cfg.projects = vec![registered_project("my-app", &proj)];
        let listed = list_projects(&cfg);
        let projects = listed["projects"].as_array().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["id"], "my-app");
        assert_eq!(projects[0]["registered"], true);
        assert_eq!(projects[0]["trusted"], false);
        assert_eq!(
            projects[0]["mcp_servers"],
            serde_json::json!(["db", "remote"])
        );
        assert_eq!(
            projects[0]["mcp_server_details"],
            serde_json::json!([
                {"name":"db","transport":"stdio","command":"private-mcp.exe"},
                {"name":"remote","transport":"http","command":null}
            ])
        );
        let safe_details = projects[0]["mcp_server_details"].to_string();
        assert!(!safe_details.contains("ARG_SECRET"));
        assert!(!safe_details.contains("ENV_SECRET"));
        assert!(!safe_details.contains("URL_SECRET"));
        assert!(!safe_details.contains("BEARER_SECRET"));
        assert!(!safe_details.contains("C:\\\\Tools"));
    }

    #[test]
    fn subfolders_are_not_listed_unless_registered() {
        let root = tempfile::tempdir().unwrap();
        // A folder with every discovery marker, plus nested children that
        // also look like projects.
        let added = root.path().join("app");
        let child = added.join("packages").join("nested");
        std::fs::create_dir_all(&child.join(".agents")).unwrap();
        for dir in [&added, &child] {
            std::fs::write(dir.join("AGENTS.md"), "# rules").unwrap();
            std::fs::write(dir.join("package.json"), "{}").unwrap();
        }
        std::fs::create_dir_all(added.join(".git")).unwrap();
        // A sibling that was never registered.
        let sibling = root.path().join("sibling");
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("AGENTS.md"), "# rules").unwrap();

        let mut cfg = Config::default();
        cfg.allowed_roots = vec![root.path().to_string_lossy().into_owned()];
        cfg.projects = vec![registered_project("app", &added)];

        let listed = list_projects(&cfg);
        let projects = listed["projects"].as_array().unwrap();
        // Exactly the one folder that was registered — no children, no
        // siblings, even though all of them carry project markers.
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0]["id"], "app");
        assert_eq!(projects[0]["registered"], true);
    }

    #[test]
    fn no_registered_projects_lists_nothing() {
        let root = tempfile::tempdir().unwrap();
        let proj = root.path().join("marked-but-unregistered");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("AGENTS.md"), "# rules").unwrap();

        let mut cfg = Config::default();
        cfg.allowed_roots = vec![root.path().to_string_lossy().into_owned()];
        let listed = list_projects(&cfg);
        assert_eq!(listed["projects"].as_array().unwrap().len(), 0);
        assert_eq!(
            listed["allowed_roots"],
            serde_json::json!([root.path().to_string_lossy().into_owned()])
        );
    }
}

/// Resolve a client-supplied cwd: a registered project id, a project
/// name, or a path. The result must exist and stay inside allowed
/// roots — an invalid cwd is an error, never a silent fallback.
pub fn resolve_cwd(cfg: &Config, cwd: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(cwd) = cwd.map(str::trim).filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if let Some(project) = cfg.projects.iter().find(|p| p.id == cwd || p.name == cwd) {
        let resolved = crate::guard::resolve_in_roots(&cfg.allowed_roots, &project.path)?;
        if !resolved.is_dir() {
            return Err(format!("Project folder does not exist: {}", project.path));
        }
        return Ok(Some(resolved));
    }
    let resolved = crate::guard::resolve_in_roots(&cfg.allowed_roots, cwd)
        .map_err(|e| format!("Invalid cwd {cwd:?}: {e}"))?;
    if !resolved.is_dir() {
        return Err(format!("cwd is not an existing folder: {cwd}"));
    }
    Ok(Some(resolved))
}

/// The registered project whose folder contains `cwd`, if any.
pub fn project_for_cwd<'a>(cfg: &'a Config, cwd: &Path) -> Option<&'a Project> {
    // Normalize both sides: Windows canonicalize() may return a
    // verbatim \\?\ path, which will not prefix-match an unnormalized cwd.
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());

    // Prefer the deepest matching root when projects are nested. The
    // most specific registered project owns its local policy.
    cfg.projects
        .iter()
        .filter_map(|project| {
            let root = Path::new(&project.path).canonicalize().ok()?;
            cwd.starts_with(&root)
                .then_some((project, root.components().count()))
        })
        .max_by_key(|(_, depth)| *depth)
        .map(|(project, _)| project)
}

/// Resolve cwd with the configured default project as fallback:
/// explicit cwd wins; absent cwd lands in `default_project_id`
/// project; a stale default id falls
/// back to None (historical first allowed root) instead of erroring.
pub fn resolve_cwd_or_default(cfg: &Config, cwd: Option<&str>) -> Result<Option<PathBuf>, String> {
    if cwd.map(str::trim).filter(|c| !c.is_empty()).is_some() {
        return resolve_cwd(cfg, cwd);
    }
    // Only a configured default redirects cwd-less calls; without
    // one the historical first-allowed-root behavior stands.
    let default_id = cfg.default_project_id.clone();
    if let Some(id) = default_id {
        if cfg.projects.iter().any(|p| p.id == id) {
            return resolve_cwd(cfg, Some(&id));
        }
    }
    Ok(None)
}
