//! Dangerous-operation classifier for Normal permission mode.
//! Deterministic and fail-closed: anything matching a dangerous pattern is
//! queued for UI approval; everything else inside allowed roots auto-allows.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    NeedsApproval(String),
}

const DELETE_PATTERNS: &[&str] = &[
    "rm -rf",
    "rm -fr",
    "rm -r ",
    "rmdir",
    "del /",
    "del ",
    "erase ",
    "remove-item",
    "format ",
    "diskpart",
    "mkfs",
    "dd if=",
    "shred",
    "wipe",
];
const INSTALL_PATTERNS: &[&str] = &[
    "npm install -g",
    "npm i -g",
    "pnpm add -g",
    "yarn global add",
    "pip install",
    "pip3 install",
    "winget install",
    "choco install",
    "scoop install",
    "apt install",
    "apt-get install",
    "yum install",
    "dnf install",
    "brew install",
    "cargo install",
    "msiexec",
    "setup.exe",
    "installer.exe",
];
const SYSTEM_PATTERNS: &[&str] = &[
    "reg add",
    "reg delete",
    "regedit",
    "sc config",
    "sc create",
    "sc delete",
    "netsh",
    "shutdown",
    "restart-computer",
    "stop-computer",
    "setx",
    "schtasks /create",
    "schtasks /delete",
    "bcdedit",
    "powershell -enc",
    "powershell -encodedcommand",
    "-encodedcommand",
    "invoke-expression",
    "iex(",
    "iex ",
    "curl | sh",
    "curl|sh",
    "wget | sh",
    "chmod 777",
    "chmod -r 777",
    "takeown",
    "icacls",
    "net user",
    "net localgroup",
    "useradd",
    "usermod",
    "passwd",
    "sudo ",
    "runas",
];
const PROFILE_PATTERNS: &[&str] = &[
    "user data",
    "google\\chrome",
    "google/chrome",
    "chromium",
    "youtube-profile",
    "channel-profile",
    "login data",
    "cookies",
];
const CREDENTIAL_PATTERNS: &[&str] = &[
    ".ssh",
    "id_rsa",
    ".aws",
    "credentials",
    ".gnupg",
    "keychain",
    "credential manager",
];

pub fn classify_command(command: &str) -> Verdict {
    let c = format!(" {} ", command.to_lowercase());
    for (patterns, reason) in [
        (DELETE_PATTERNS, "delete/destructive command"),
        (INSTALL_PATTERNS, "software installation"),
        (SYSTEM_PATTERNS, "system configuration / privilege change"),
        (PROFILE_PATTERNS, "touches a browser/channel profile"),
        (CREDENTIAL_PATTERNS, "touches credential material"),
    ] {
        for p in patterns {
            if c.contains(p) {
                return Verdict::NeedsApproval(format!("{reason} (matched '{p}')"));
            }
        }
    }
    Verdict::Allow
}

pub fn classify_path_write(path: &std::path::Path) -> Verdict {
    if crate::guard::looks_like_channel_profile(path) {
        return Verdict::NeedsApproval("write inside a browser/channel profile".into());
    }
    Verdict::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_commands_allow() {
        for cmd in [
            "npm run render:full",
            "ffmpeg -i in.mp4 -c:v h264_nvenc out.mp4",
            "git status",
            "cargo test",
            "node scripts/qa.js --check",
            "dir",
            "ls -la",
        ] {
            assert_eq!(classify_command(cmd), Verdict::Allow, "{cmd}");
        }
    }

    #[test]
    fn dangerous_commands_need_approval() {
        for cmd in [
            "rm -rf build",
            "del /s /q *.tmp",
            "Remove-Item -Recurse out",
            "npm install -g something",
            "pip install requests",
            "winget install Google.Chrome",
            "reg add HKCU\\Software\\X /v Y",
            "shutdown /r /t 0",
            "powershell -EncodedCommand AAAA",
            "type \"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cookies\"",
            "cat ~/.ssh/id_rsa",
            "sudo apt install ffmpeg",
            "format D:",
        ] {
            assert!(
                matches!(classify_command(cmd), Verdict::NeedsApproval(_)),
                "{cmd}"
            );
        }
    }
}
