//! Secret storage.
//!
//! Windows: Windows Credential Manager via the `keyring` crate
//! (cfg(windows); NOT yet verified on a real Windows machine — see README).
//! Other platforms (Linux dev): a JSON file with 0600 permissions in the
//! data dir. This fallback is DEV-ONLY and the UI/README say so plainly.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Secrets {
    pub api_key: String,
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
            Secrets {
                api_key: win_get("api_key"),
                cloudflare_token: win_get("cloudflare_token"),
            }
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
fn win_get(name: &str) -> String {
    keyring::Entry::new("muse-agent", name)
        .ok()
        .and_then(|e| e.get_password().ok())
        .unwrap_or_default()
}

#[cfg(windows)]
fn win_set(name: &str, value: &str) -> anyhow::Result<()> {
    let entry = keyring::Entry::new("muse-agent", name)
        .map_err(|e| anyhow::anyhow!("Credential Manager open failed: {e}"))?;
    entry
        .set_password(value)
        .map_err(|e| anyhow::anyhow!("Credential Manager save failed: {e}"))
}

#[cfg(windows)]
fn win_delete(name: &str) {
    if let Ok(entry) = keyring::Entry::new("muse-agent", name) {
        let _ = entry.delete_credential();
    }
}
