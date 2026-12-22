//! Effective execution policy and OS sandbox boundary.
use crate::config::{Config, PermissionMode};
use mxc_sdk::v1::{ContainerRequest, Containment, FilesystemPolicy, UiPolicy};
use std::path::{Path, PathBuf};
use tokio::process::Command;

pub use crate::config::SandboxMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePolicy {
    pub permission_mode: PermissionMode,
    pub sandbox_mode: SandboxMode,
    pub allowed_roots: Vec<PathBuf>,
}

impl EffectivePolicy {
    pub fn for_cwd(cfg: &Config, cwd: Option<&Path>) -> Result<Self, String> {
        for root in &cfg.allowed_roots {
            crate::guard::validate_root(root)?;
        }

        Ok(Self {
            permission_mode: crate::projects::effective_permission_mode(cfg, cwd),
            sandbox_mode: cwd
                .and_then(|cwd| crate::projects::project_for_cwd(cfg, cwd))
                .map(|project| {
                    crate::projects::effective_project_sandbox(
                        cfg.sandbox_mode,
                        project.sandbox_override,
                    )
                })
                .unwrap_or(cfg.sandbox_mode),
            allowed_roots: cfg.allowed_roots.iter().map(PathBuf::from).collect(),
        })
    }

    fn writable_roots(&self) -> Vec<String> {
        if self.permission_mode == PermissionMode::ReadOnly {
            Vec::new()
        } else {
            self.allowed_roots
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect()
        }
    }

    fn readonly_roots(&self) -> Vec<String> {
        if self.permission_mode == PermissionMode::ReadOnly {
            self.allowed_roots
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect()
        } else {
            Vec::new()
        }
    }
}

pub enum SandboxLaunch {
    Direct(Command),
    Mxc(ContainerRequest),
}

pub trait OsSandbox {
    fn name(&self) -> &'static str;
    fn launch(
        &self,
        command: &str,
        cwd: &Path,
        policy: &EffectivePolicy,
    ) -> Result<SandboxLaunch, String>;
}

pub fn launch(
    command: &str,
    cwd: &Path,
    policy: &EffectivePolicy,
) -> Result<SandboxLaunch, String> {
    match policy.sandbox_mode {
        SandboxMode::Disabled | SandboxMode::External => {
            let mut cmd = crate::platform::shell_command(command);
            crate::jobs::configure_shell_command(&mut cmd);
            Ok(SandboxLaunch::Direct(cmd))
        }
        SandboxMode::Managed => current().launch(command, cwd, policy),
    }
}

pub fn mxc_request(command: &str, cwd: &Path, policy: &EffectivePolicy) -> ContainerRequest {
    ContainerRequest {
        command: command.to_string(),
        filesystem: Some(FilesystemPolicy {
            readwrite_paths: policy.writable_roots(),
            readonly_paths: policy.readonly_roots(),
            denied_paths: Vec::new(),
            clear_policy_on_exit: Some(true),
        }),
        network: None,
        // MXC's UiPolicy defaults to disable=true, which can prevent ordinary
        // Windows executables such as whoami/powershell from initializing with
        // STATUS_DLL_INIT_FAILED (0xC0000142).
        //
        // Allow Win32k/UI access while retaining the filesystem sandbox.
        ui: Some(UiPolicy {
            disable: false,
            ..Default::default()
        }),
        timeout_ms: None,
        containment: Containment::Process,
        container_name: None,
        working_directory: Some(cwd.to_string_lossy().into_owned()),
        // Preserve the user's harvested shell environment, but layer it over
        // MXC's normal Windows process environment instead of replacing the
        // backend's default environment block wholesale.
        environment: Some(crate::shell_env::applied_env()),
        inherit_default_environment: Some(true),
    }
}

pub fn set_timeout(request: &mut ContainerRequest, timeout_secs: Option<u64>) {
    request.timeout_ms =
        timeout_secs.map(|seconds| seconds.saturating_mul(1000).min(u32::MAX as u64) as u32);
}

fn current() -> Box<dyn OsSandbox> {
    #[cfg(windows)]
    {
        Box::new(WindowsSandbox)
    }

    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxSandbox)
    }

    #[cfg(target_os = "macos")]
    {
        Box::new(MacOsSandbox)
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Box::new(UnsupportedSandbox)
    }
}

fn mxc_launch(
    command: &str,
    cwd: &Path,
    policy: &EffectivePolicy,
) -> Result<SandboxLaunch, String> {
    if policy.allowed_roots.is_empty() {
        return Err("OS sandbox requires at least one allowed root".into());
    }
    Ok(SandboxLaunch::Mxc(mxc_request(command, cwd, policy)))
}

#[cfg(windows)]
struct WindowsSandbox;

#[cfg(windows)]
impl OsSandbox for WindowsSandbox {
    fn name(&self) -> &'static str {
        "mxc-processcontainer"
    }

    fn launch(
        &self,
        command: &str,
        cwd: &Path,
        policy: &EffectivePolicy,
    ) -> Result<SandboxLaunch, String> {
        mxc_launch(command, cwd, policy)
    }
}

#[cfg(target_os = "linux")]
struct LinuxSandbox;

#[cfg(target_os = "linux")]
impl OsSandbox for LinuxSandbox {
    fn name(&self) -> &'static str {
        "mxc-bubblewrap"
    }

    fn launch(
        &self,
        command: &str,
        cwd: &Path,
        policy: &EffectivePolicy,
    ) -> Result<SandboxLaunch, String> {
        mxc_launch(command, cwd, policy)
    }
}

#[cfg(target_os = "macos")]
struct MacOsSandbox;

#[cfg(target_os = "macos")]
impl OsSandbox for MacOsSandbox {
    fn name(&self) -> &'static str {
        "mxc-seatbelt"
    }

    fn launch(
        &self,
        command: &str,
        cwd: &Path,
        policy: &EffectivePolicy,
    ) -> Result<SandboxLaunch, String> {
        mxc_launch(command, cwd, policy)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
struct UnsupportedSandbox;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
impl OsSandbox for UnsupportedSandbox {
    fn name(&self) -> &'static str {
        "unsupported"
    }

    fn launch(
        &self,
        _command: &str,
        _cwd: &Path,
        _policy: &EffectivePolicy,
    ) -> Result<SandboxLaunch, String> {
        Err("No supported OS sandbox backend is available on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_mode_defaults_to_managed() {
        assert_eq!(SandboxMode::default(), SandboxMode::Managed);
        assert_eq!(SandboxMode::Managed.as_str(), "managed");
        assert_eq!(SandboxMode::External.as_str(), "external");
        assert_eq!(SandboxMode::Disabled.as_str(), "disabled");
    }

    #[test]
    fn readonly_policy_has_no_write_roots() {
        let policy = EffectivePolicy {
            permission_mode: PermissionMode::ReadOnly,
            sandbox_mode: SandboxMode::Managed,
            allowed_roots: vec![PathBuf::from("C:\\workspace")],
        };
        assert!(policy.writable_roots().is_empty());
        assert_eq!(policy.readonly_roots(), vec![String::from("C:\\workspace")]);
    }

    #[test]
    fn effective_policy_uses_project_override() {
        let mut cfg = Config::default();
        cfg.allowed_roots = vec![std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned()];
        cfg.permission_mode = PermissionMode::Normal;
        let project = std::env::current_dir().unwrap();
        cfg.projects.push(crate::config::Project {
            id: "project".into(),
            name: "project".into(),
            path: project.to_string_lossy().into_owned(),
            trusted: false,
            trusted_config_hash: None,
            added_at: String::new(),
            last_opened_at: None,
            permission_override: Some(PermissionMode::Full),
            sandbox_override: Some(SandboxMode::Disabled),
        });
        let policy = EffectivePolicy::for_cwd(&cfg, Some(&project)).unwrap();
        assert_eq!(policy.permission_mode, PermissionMode::Full);
        assert_eq!(policy.sandbox_mode, SandboxMode::Disabled);
    }
}
