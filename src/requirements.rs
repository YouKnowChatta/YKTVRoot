use crate::config::{discover_sdb, find_on_path, AppConfig};
use crate::discover::local_scan_ranges;
use crate::home::{self, signer_local_ready};
use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InstallHint {
    pub label: String,
    pub detail: String,
    pub commands: Vec<String>,
    pub url: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RequirementCheck {
    pub id: String,
    pub title: String,
    pub required: bool,
    pub optional: bool,
    pub bundled: bool,
    pub ok: bool,
    pub status: String,
    pub detected: String,
    pub why: String,
    pub hint: InstallHint,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SystemReport {
    pub os_name: String,
    pub os_version: String,
    pub family: String,
    pub arch: String,
    pub checks: Vec<RequirementCheck>,
    pub scan_ranges: Vec<String>,
    pub scan_notes: Vec<String>,
    pub ready_to_root: bool,
    pub ready_to_sign: bool,
    pub tv_steps: Vec<String>,
}

fn read_os_release() -> (String, String, String) {
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        let mut name = String::new();
        let mut version = String::new();
        let mut build_id = String::new();
        let mut id = String::new();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let val = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "NAME" => name = val,
                "VERSION_ID" | "VERSION" => {
                    if version.is_empty() {
                        version = val;
                    }
                }
                "BUILD_ID" => build_id = val,
                "ID" => id = val.to_ascii_lowercase(),
                _ => {}
            }
        }
        if version.is_empty() {
            version = build_id;
        }
        return (name, version, id);
    }
    (String::new(), String::new(), String::new())
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn linux_openssl_command(distro_id: &str, distro_like: &str) -> String {
    let ids = format!("{distro_id} {distro_like}");
    if ids.contains("arch") || ids.contains("manjaro") {
        "sudo pacman -S --needed openssl".to_string()
    } else if ids.contains("debian") || ids.contains("ubuntu") || ids.contains("mint") {
        "sudo apt update && sudo apt install -y openssl".to_string()
    } else if ids.contains("fedora")
        || ids.contains("rhel")
        || ids.contains("centos")
        || ids.contains("rocky")
    {
        "sudo dnf install -y openssl".to_string()
    } else if ids.contains("suse") || ids.contains("opensuse") {
        "sudo zypper install -y openssl".to_string()
    } else if ids.contains("alpine") {
        "sudo apk add openssl".to_string()
    } else {
        "Install the 'openssl' package with your Linux package manager".to_string()
    }
}

fn linux_node_command(distro_id: &str, distro_like: &str) -> String {
    let ids = format!("{distro_id} {distro_like}");
    if ids.contains("arch") || ids.contains("manjaro") {
        "sudo pacman -S --needed nodejs npm".to_string()
    } else if ids.contains("debian") || ids.contains("ubuntu") || ids.contains("mint") {
        "sudo apt update && sudo apt install -y nodejs npm".to_string()
    } else if ids.contains("fedora")
        || ids.contains("rhel")
        || ids.contains("centos")
        || ids.contains("rocky")
    {
        "sudo dnf install -y nodejs npm".to_string()
    } else if ids.contains("suse") || ids.contains("opensuse") {
        "sudo zypper install -y nodejs npm".to_string()
    } else if ids.contains("alpine") {
        "sudo apk add nodejs npm".to_string()
    } else {
        "Install Node.js LTS from https://nodejs.org/en/download or your package manager"
            .to_string()
    }
}

fn detect_os() -> (String, String, String, String, String) {
    let arch = std::env::consts::ARCH.to_string();
    match std::env::consts::OS {
        "linux" => {
            let (name, version, id) = read_os_release();
            let id_like = fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|t| {
                    t.lines().find_map(|l| {
                        let (k, v) = l.split_once('=')?;
                        (k.trim() == "ID_LIKE").then(|| v.trim().trim_matches('"').to_string())
                    })
                })
                .unwrap_or_default();
            (
                if name.is_empty() {
                    "Linux".to_string()
                } else {
                    name
                },
                version,
                "linux".to_string(),
                arch,
                format!("{id} {id_like}"),
            )
        }
        "macos" => {
            let version = command_output("sw_vers", &["-productVersion"]).unwrap_or_default();
            (
                "macOS".to_string(),
                version,
                "macos".to_string(),
                arch,
                String::new(),
            )
        }
        "windows" => {
            let version = command_output("cmd", &["/C", "ver"]).unwrap_or_default();
            (
                "Windows".to_string(),
                version,
                "windows".to_string(),
                arch,
                String::new(),
            )
        }
        other => (
            other.to_string(),
            String::new(),
            other.to_string(),
            arch,
            String::new(),
        ),
    }
}

pub fn detect_system(config: &AppConfig) -> SystemReport {
    let (os_name, os_version, family, arch, distro_key) = detect_os();
    let distro_id = distro_key.split_whitespace().next().unwrap_or("");
    let mut checks = Vec::new();

    let mut bundled = RequirementCheck {
        id: "bundled".to_string(),
        title: "TV payloads, Home helper & signer library".to_string(),
        required: true,
        bundled: true,
        ok: true,
        status: "BUNDLED".to_string(),
        detected: "SamsungTvArchiveRoot.dll · HomeRouting.dll · tizen.js 1.0.1 + sign.js".to_string(),
        why: "These files are built into YKTVRoot: the archive-root launcher payload staged during every uid=0 command, the .NET HomeRouting helper used to read/assign Home and startup as UID 5001, and the tizen.js signer used for custom home-screen widgets. Nothing extra needs to be downloaded for them.".to_string(),
        ..Default::default()
    };
    bundled.hint = InstallHint {
        label: "No action needed".to_string(),
        detail: "Bundled with the app. The signer library is extracted to your YKTVRoot config folder on first signing use.".to_string(),
        commands: vec![],
        url: None,
    };
    checks.push(bundled);

    let openssl_path = find_on_path("openssl");
    let openssl_detail = openssl_path
        .as_ref()
        .map(|p| {
            let version = command_output(&p.to_string_lossy(), &["version"])
                .and_then(|v| v.lines().next().map(|s| s.to_string()))
                .unwrap_or_default();
            if version.is_empty() {
                p.display().to_string()
            } else {
                format!("{} — {version}", p.display())
            }
        })
        .unwrap_or_default();
    let openssl_hint = match family.as_str() {
        "linux" => InstallHint {
            label: format!("Install OpenSSL on {os_name}"),
            detail: "Use your distribution's package manager, then restart YKTVRoot so the updated PATH is picked up. If the app still cannot find it, set its full path or install it into a directory on PATH.".to_string(),
            commands: vec![linux_openssl_command(distro_id, &distro_key)],
            url: Some("https://www.openssl.org/".to_string()),
        },
        "macos" => InstallHint {
            label: "Install OpenSSL on macOS".to_string(),
            detail: "Install Homebrew's OpenSSL formula, or install the Xcode Command Line Tools which provide the openssl command. Restart YKTVRoot afterwards.".to_string(),
            commands: vec![
                "xcode-select --install".to_string(),
                "brew install openssl@3".to_string(),
            ],
            url: Some("https://formulae.brew.sh/formula/openssl@3".to_string()),
        },
        "windows" => InstallHint {
            label: "Install OpenSSL on Windows".to_string(),
            detail: "Install a Windows OpenSSL build with winget (or the official installer), then make sure its bin folder is on PATH and restart YKTVRoot. Git for Windows' openssl.exe also works if its usr/bin folder is on PATH.".to_string(),
            commands: vec![
                "winget install --id ShiningLight.OpenSSL.Light -e".to_string(),
                "where openssl".to_string(),
            ],
            url: Some("https://slproweb.com/products/Win32OpenSSL.html".to_string()),
        },
        _ => InstallHint {
            label: "Install OpenSSL".to_string(),
            detail: "Install OpenSSL and make sure the openssl executable is on PATH.".to_string(),
            commands: vec![],
            url: Some("https://www.openssl.org/".to_string()),
        },
    };
    checks.push(RequirementCheck {
        id: "openssl".to_string(),
        title: "OpenSSL".to_string(),
        required: true,
        optional: false,
        bundled: false,
        ok: openssl_path.is_some(),
        status: if openssl_path.is_some() { "READY".to_string() } else { "MISSING".to_string() },
        detected: openssl_detail,
        why: "archive-root generates a fresh RSA-2048 key and signs the temporary tar.gz with OpenSSL. Samsung's launcher verifies that signature before running the root script. The private key only exists in a host temporary folder and is deleted after the command.".to_string(),
        hint: openssl_hint,
    });

    let sdb_path = discover_sdb(config);
    let sdb_exe = if cfg!(windows) { "sdb.exe" } else { "sdb" };
    let sdb_hint = match family.as_str() {
        "linux" => {
            let standalone = if arch == "x86_64" || arch == "x86" {
                vec![
                    "curl -fLO https://download.tizen.org/sdk/tizenstudio/official/binary/sdb_4.2.36_ubuntu-64.zip".to_string(),
                    "printf '%s  %s\\n' addf825e1a886a9f220cb3d287e74438cae0ffafe5821b9baca9d4f6c7de5124 sdb_4.2.36_ubuntu-64.zip | sha256sum -c -".to_string(),
                    "unzip -o sdb_4.2.36_ubuntu-64.zip".to_string(),
                    "install -m 755 sdb-pkg/data/tools/sdb ~/.local/bin/sdb".to_string(),
                    "~/.local/bin/sdb version".to_string(),
                ]
            } else {
                vec![
                    "# Samsung's standalone package is x86-64 only.".to_string(),
                    "# Install Tizen Studio for Linux or run the x86-64 sdb under x86 emulation.".to_string(),
                ]
            };
            InstallHint {
                label: "Install Samsung SDB on Linux".to_string(),
                detail: "Download Samsung's standalone SDB 4.2.36 package (x86-64). The checksum is checked before use; then install it into ~/.local/bin (or point YKTVRoot at the extracted sdb in Settings). Installing full Tizen Studio from Samsung/Tizen also works. sdb is proprietary to Samsung and is not bundled with YKTVRoot.".to_string(),
                commands: standalone,
                url: Some("https://developer.tizen.org/development/tizen-studio/download".to_string()),
            }
        }
        "macos" => InstallHint {
            label: "Install Samsung SDB on macOS".to_string(),
            detail: "Download and install Tizen Studio for macOS from Samsung/Tizen, then add its tools folder to PATH or select sdb in YKTVRoot Settings. sdb is proprietary to Samsung and is not bundled.".to_string(),
            commands: vec![
                "echo 'export PATH=\"$HOME/tizen-studio/tools:$PATH\"' >> ~/.zshrc".to_string(),
                "source ~/.zshrc && sdb version".to_string(),
            ],
            url: Some("https://developer.tizen.org/development/tizen-studio/download".to_string()),
        },
        "windows" => InstallHint {
            label: "Install Samsung SDB on Windows".to_string(),
            detail: "Download and install Tizen Studio for Windows, then add C:\\tizen-studio\\tools to PATH (or set the sdb.exe path in YKTVRoot Settings) and restart YKTVRoot. sdb is proprietary to Samsung and is not bundled.".to_string(),
            commands: vec![
                "setx PATH \"%PATH%;C:\\tizen-studio\\tools\"".to_string(),
                "C:\\tizen-studio\\tools\\sdb.exe version".to_string(),
            ],
            url: Some("https://developer.tizen.org/development/tizen-studio/download".to_string()),
        },
        _ => InstallHint {
            label: "Install Samsung SDB".to_string(),
            detail: "Install Samsung SDB / Tizen Studio for your OS and make sure sdb is on PATH.".to_string(),
            commands: vec![],
            url: Some("https://developer.tizen.org/development/tizen-studio/download".to_string()),
        },
    };
    checks.push(RequirementCheck {
        id: "sdb".to_string(),
        title: "Samsung SDB (Smart Development Bridge)".to_string(),
        required: true,
        optional: false,
        bundled: false,
        ok: sdb_path.is_some(),
        status: if sdb_path.is_some() { "READY".to_string() } else { "MISSING".to_string() },
        detected: sdb_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| format!("{sdb_exe} not found on PATH or in Tizen Studio folders")),
        why: "SDB is Samsung's debug bridge. YKTVRoot uses it for the SVE-2025-50109 package-name shell injection and to copy the small signed-archive staging files during every root command. It is proprietary Samsung software, so it cannot be bundled; the app prompts you to install it from Samsung/Tizen instead.".to_string(),
        hint: sdb_hint,
    });

    let node_name = if cfg!(windows) { "node.exe" } else { "node" };
    let node_path = find_on_path(node_name);
    let node_detail = node_path
        .as_ref()
        .map(|p| {
            let version = command_output(&p.to_string_lossy(), &["--version"]).unwrap_or_default();
            if version.is_empty() {
                p.display().to_string()
            } else {
                format!("{} — Node {version}", p.display())
            }
        })
        .unwrap_or_default();
    let node_hint = match family.as_str() {
        "linux" => InstallHint {
            label: format!("Install Node.js LTS on {os_name} (optional)"),
            detail: "Only needed to run the bundled signer for unsigned custom widgets. Use your package manager or download Node.js LTS, then restart YKTVRoot.".to_string(),
            commands: vec![linux_node_command(distro_id, &distro_key)],
            url: Some("https://nodejs.org/en/download".to_string()),
        },
        "macos" => InstallHint {
            label: "Install Node.js LTS on macOS (optional)".to_string(),
            detail: "Only needed to run the bundled signer for unsigned custom widgets.".to_string(),
            commands: vec!["brew install node".to_string()],
            url: Some("https://nodejs.org/en/download".to_string()),
        },
        "windows" => InstallHint {
            label: "Install Node.js LTS on Windows (optional)".to_string(),
            detail: "Only needed to run the bundled signer for unsigned custom widgets.".to_string(),
            commands: vec!["winget install --id OpenJS.NodeJS.LTS -e".to_string()],
            url: Some("https://nodejs.org/en/download".to_string()),
        },
        _ => InstallHint {
            label: "Install Node.js LTS (optional)".to_string(),
            detail: "Only needed to run the bundled signer.".to_string(),
            commands: vec![],
            url: Some("https://nodejs.org/en/download".to_string()),
        },
    };
    checks.push(RequirementCheck {
        id: "node".to_string(),
        title: "Node.js (optional — for signing unsigned widgets)".to_string(),
        required: false,
        optional: true,
        bundled: false,
        ok: node_path.is_some(),
        status: if node_path.is_some() { "READY".to_string() } else { "OPTIONAL".to_string() },
        detected: node_detail,
        why: "Node.js runs the bundled tizen.js signer when you sign an unsigned .wgt (for example your own modified home screen) with the TV's existing Samsung developer certificates. It is NOT needed for probing, rooting, telemetry cleanup, installing already-signed widgets or switching Home.".to_string(),
        hint: node_hint,
    });

    let cert_ready = home::signer_cert_ready();
    checks.push(RequirementCheck {
        id: "cert".to_string(),
        title: "TV signing certificate bundle (optional — provisioned from your TV)".to_string(),
        required: false,
        optional: true,
        bundled: false,
        ok: cert_ready,
        status: if cert_ready { "READY".to_string() } else { "AFTER ROOT".to_string() },
        detected: if cert_ready {
            format!("{} (private, mode 0600)", home::private_cert_path().display())
        } else {
            "Not provisioned yet".to_string()
        },
        why: "Your TV already stores its own Samsung developer certificates in /home/owner/share/tizenbrewInstallerConfig.json. After root works, YKTVRoot can read that bundle into a private 0600 file on this computer so the bundled signer can sign new widgets locally. The secret values are never shown or written to logs.".to_string(),
        hint: InstallHint {
            label: "Provision it from your TV after root".to_string(),
            detail: "Steps: 1) choose your TV on Overview, 2) run Probe and Obtain Root, 3) open Settings and click 'Provision certs from TV'. Keep the certificate expiry date in mind; Samsung developer certificates can expire, after which signing needs a fresh certificate.".to_string(),
            commands: vec!["yktvroot home provision-certs".to_string()],
            url: None,
        },
    });

    let (scan_ranges, scan_notes) = local_scan_ranges();
    let ready_to_root = checks.iter().filter(|c| c.required).all(|c| c.ok);
    let ready_to_sign = node_path.is_some() && cert_ready && signer_local_ready();
    SystemReport {
        os_name,
        os_version,
        family,
        arch,
        checks,
        scan_ranges,
        scan_notes,
        ready_to_root,
        ready_to_sign,
        tv_steps: vec![
            "Turn the TV on and connect it to the same home Wi-Fi/LAN as this computer.".to_string(),
            "On the TV open Apps (or Smart Hub → Apps) → App Settings and enter PIN 12345.".to_string(),
            "Enable Developer Mode and set Host PC IP to this computer's LAN address shown on Probe / Settings (the app auto-detects it).".to_string(),
            "Fully power-cycle the TV (unplug for ~1 minute if standby does not restart it). Do not interrupt an update or active use.".to_string(),
            "Return to YKTVRoot's Overview, choose your TV, run Probe, then Obtain Root. Every root command cleans up its staging files afterwards.".to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_report_always_has_bundled_and_explanations() {
        let report = detect_system(&AppConfig::default());
        let bundled = report.checks.iter().find(|c| c.id == "bundled").unwrap();
        assert!(bundled.bundled && bundled.ok);
        for c in &report.checks {
            assert!(!c.why.is_empty(), "{} needs an explanation", c.id);
        }
        let node = report.checks.iter().find(|c| c.id == "node").unwrap();
        assert!(node.optional && !node.required);
        let sdb = report.checks.iter().find(|c| c.id == "sdb").unwrap();
        assert!(sdb.required);
        if !sdb.ok {
            assert!(!sdb.hint.commands.is_empty() || sdb.hint.url.is_some());
        }
    }
}
