//! Secret storage.
//!
//! Windows: Windows Credential Manager via the `keyring` crate
//! (cfg(windows); NOT yet verified on a real Windows machine — see README).
//! Other platforms (Linux dev): a JSON file with 0600 permissions in the
//! data dir. This fallback is DEV-ONLY and the UI/README say so plainly.

use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Secrets {
    pub api_key: String,
    /// Read-only key for GET /file links in chat. Separate from the
    /// full-control MCP api_key: a leaked file link can only read
    /// files inside allowed roots, never run commands or write.
    #[serde(default)]
    pub file_key: String,
    #[serde(default)]
    pub cloudflare_token: String,
}

pub fn backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "Windows Credential Manager"
    }
    #[cfg(not(windows))]
    {
        "DEV-ONLY file (0600) — not for production"
    }
}

pub struct SecretStore {
    #[cfg(not(windows))]
    file: PathBuf,
}

impl SecretStore {
    pub fn new(data_dir: &std::path::Path) -> Self {
        #[cfg(not(windows))]
        {
            SecretStore {
                file: data_dir.join("secrets.dev.json"),
            }
        }
        #[cfg(windows)]
        {
            let _ = data_dir;
            SecretStore {}
        }
    }

    pub fn load(&self) -> Secrets {
        #[cfg(windows)]
        {
            // Rename migration: read the new Credential Manager
            // service first, fall back to the pre-rename services
            // ("muse-device-agent", then "muse-agent"), and persist
            // what was found under the new name so the API key /
            // tunnel token survive the rename without re-entry.
            let secrets = Secrets {
                api_key: win_get_migrating("api_key"),
                file_key: win_get_migrating("file_key"),
                cloudflare_token: win_get_migrating("cloudflare_token"),
            };
            if !secrets.api_key.is_empty()
                || !secrets.file_key.is_empty()
                || !secrets.cloudflare_token.is_empty()
            {
                let _ = self.save(&secrets);
            }
            secrets
        }
        #[cfg(not(windows))]
        {
            std::fs::read_to_string(&self.file)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        }
    }

    pub fn save(&self, secrets: &Secrets) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            win_set("api_key", &secrets.api_key)?;
            if secrets.file_key.is_empty() {
                win_delete("file_key");
            } else {
                win_set("file_key", &secrets.file_key)?;
            }
            if secrets.cloudflare_token.is_empty() {
                win_delete("cloudflare_token");
            } else {
                win_set("cloudflare_token", &secrets.cloudflare_token)?;
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            if let Some(parent) = self.file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&self.file, serde_json::to_string(secrets)?)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&self.file, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
const SERVICE: &str = "agent-hands";
#[cfg(windows)]
const LEGACY_SERVICES: [&str; 2] = ["muse-device-agent", "muse-agent"];

#[cfg(windows)]
fn win_get_from(service: &str, name: &str) -> String {
    keyring::Entry::new(service, name)
        .ok()
        .and_then(|e| e.get_password().ok())
        .unwrap_or_default()
}

#[cfg(windows)]
fn win_get_migrating(name: &str) -> String {
    for service in [SERVICE, LEGACY_SERVICES[0], LEGACY_SERVICES[1]] {
        let value = win_get_from(service, name);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}

#[cfg(windows)]
fn win_set(name: &str, value: &str) -> anyhow::Result<()> {
    let entry = keyring::Entry::new(SERVICE, name)
        .map_err(|e| anyhow::anyhow!("Credential Manager open failed: {e}"))?;
    entry
        .set_password(value)
        .map_err(|e| anyhow::anyhow!("Credential Manager save failed: {e}"))
}

#[cfg(windows)]
fn win_delete(name: &str) {
    // Delete from every name so a removed token cannot resurrect
    // through a legacy fallback on the next load.
    for service in [SERVICE, LEGACY_SERVICES[0], LEGACY_SERVICES[1]] {
        if let Ok(entry) = keyring::Entry::new(service, name) {
            let _ = entry.delete_credential();
        }
    }
}
