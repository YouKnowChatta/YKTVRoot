use crate::archive_root::{archive_root_exec, RootRequest, UploadFile};
use crate::config::{config_dir, data_dir};
use crate::model::RootProof;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{NaiveDateTime, Utc};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const HOME_HELPER_DLL: &[u8] = include_bytes!("../assets/home/HomeRouting.dll");
pub const HOME_HELPER_RUNTIMECONFIG: &[u8] =
    include_bytes!("../assets/home/HomeRouting.runtimeconfig.json");
pub const HOME_HELPER_DEPS: &[u8] = include_bytes!("../assets/home/HomeRouting.deps.json");
const SIGNER_JS: &[u8] = include_bytes!("../assets/signer/sign.js");
const TIZENJS_ARCHIVE: &[u8] = include_bytes!("../assets/signer/tizenjs.tar.gz");
pub const STOCK_HOME_APP: &str = "com.samsung.tv.csfs";
pub const YKTV_HOME_APP: &str = "YKTVLaunch.YKTV";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WgtInfo {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub package_id: Option<String>,
    pub app_id: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub required_version: Option<String>,
    pub signed: bool,
    pub author_cert_expires: Option<String>,
    pub author_cert_expired: Option<bool>,
    pub entry_count: usize,
    pub error: Option<String>,
}

impl WgtInfo {
    pub fn display_name(&self) -> String {
        let name = self.name.as_deref().unwrap_or("Unknown widget");
        let version = self.version.as_deref().unwrap_or("?");
        match &self.app_id {
            Some(id) => format!("{name} · v{version} · {id}"),
            None => format!("{name} · v{version}"),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomePackage {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomeApp {
    pub name: String,
    pub app_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomeState {
    pub target: String,
    pub scanned_at: String,
    pub packages: Vec<HomePackage>,
    pub apps: Vec<HomeApp>,
    pub home_op: Option<String>,
    pub home_appid_system: Option<String>,
    pub home_appid_user: Option<String>,
    pub startup_appid_system: Option<String>,
    pub startup_appid_user: Option<String>,
    pub booting_appid_backup: Option<String>,
    pub foreground_appid: Option<String>,
    pub root_verified: bool,
    pub cleanup_ok: bool,
    pub raw_output: String,
}

impl HomeState {
    pub fn current_home(&self) -> &str {
        self.home_op
            .as_deref()
            .or(self.home_appid_system.as_deref())
            .or(self.home_appid_user.as_deref())
            .unwrap_or("unknown")
    }

    pub fn current_startup(&self) -> &str {
        self.startup_appid_system
            .as_deref()
            .or(self.startup_appid_user.as_deref())
            .unwrap_or("unknown")
    }

    pub fn current_home_app(&self) -> Option<&HomeApp> {
        let cur = self.current_home();
        self.apps.iter().find(|a| a.app_id == cur)
    }

    pub fn wgt_packages(&self) -> Vec<&HomePackage> {
        let mut out: Vec<&HomePackage> = self.packages.iter().filter(|p| p.kind == "wgt").collect();
        out.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        out
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WgtInstallResult {
    pub target: String,
    pub package_id: String,
    pub app_id: String,
    pub local_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub installed: bool,
    pub verified: bool,
    pub pkg_found: usize,
    pub app_found: usize,
    pub pkgcmd_rc: Option<i32>,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomeSetResult {
    pub target: String,
    pub target_app: String,
    pub set_startup: bool,
    pub success: bool,
    pub native_set_ok: bool,
    pub home_op_before: Option<String>,
    pub home_op_after: Option<String>,
    pub home_appid_system: Option<String>,
    pub home_appid_user: Option<String>,
    pub startup_appid_system: Option<String>,
    pub startup_appid_user: Option<String>,
    pub booting_appid_backup: Option<String>,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppLaunchResult {
    pub target: String,
    pub app_id: String,
    pub launch_rc: Option<i32>,
    pub foreground_appid: Option<String>,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemovalStatus {
    WouldRemove,
    Removed,
    Skipped,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalEntry {
    pub id: String,
    pub status: RemovalStatus,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageRemovalReport {
    pub target: String,
    pub dry_run: bool,
    pub entries: Vec<RemovalEntry>,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
}

pub fn with_home_helper(req: &RootRequest) -> RootRequest {
    let mut out = req.clone();
    for (name, bytes) in [
        ("HomeRouting.dll", HOME_HELPER_DLL.to_vec()),
        (
            "HomeRouting.runtimeconfig.json",
            HOME_HELPER_RUNTIMECONFIG.to_vec(),
        ),
        ("HomeRouting.deps.json", HOME_HELPER_DEPS.to_vec()),
    ] {
        if !out.uploads.iter().any(|u| u.remote_name == name) {
            out.uploads.push(UploadFile {
                remote_name: name.to_string(),
                bytes,
            });
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn valid_package_id(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 64
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn package_removal_block(state: &HomeState, pkg: &HomePackage) -> Option<&'static str> {
    let lower = pkg.id.to_ascii_lowercase();
    if lower == "com.samsung.tv.csfs"
        || lower.starts_with("org.tizen.")
        || lower.starts_with("com.samsung.tv.coba.")
        || lower.starts_with("com.samsung.tv.home.")
        || lower.contains("display-manager")
        || lower.contains("drm")
        || lower.contains("launcher")
    {
        return Some("core TV package");
    }
    for app_id in [
        state.home_op.as_deref(),
        state.home_appid_system.as_deref(),
        state.home_appid_user.as_deref(),
        state.startup_appid_system.as_deref(),
        state.startup_appid_user.as_deref(),
        state.booting_appid_backup.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if app_id == pkg.id
            || app_id
                .strip_prefix(&pkg.id)
                .is_some_and(|s| s.starts_with('.'))
        {
            return Some("active Home or startup package");
        }
    }
    None
}

pub fn selected_removable_packages(
    state: &HomeState,
    ids: &[String],
) -> Result<Vec<HomePackage>, String> {
    let mut selected = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if !valid_package_id(id) {
            return Err(format!("invalid package id: {id}"));
        }
        let pkg = state
            .packages
            .iter()
            .find(|pkg| &pkg.id == id)
            .ok_or_else(|| format!("package no longer in scan: {id}"))?;
        if let Some(reason) = package_removal_block(state, pkg) {
            return Err(format!("cannot remove {id}: {reason}"));
        }
        if seen.insert(id.clone()) {
            selected.push(pkg.clone());
        }
    }
    if selected.is_empty() {
        return Err("select at least one package".to_string());
    }
    Ok(selected)
}

pub fn parse_removal_output(target: &str, dry_run: bool, output: &str) -> PackageRemovalReport {
    let entries = output
        .lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, '|');
            let status = match fields.next()? {
                "WOULD_REMOVE" => RemovalStatus::WouldRemove,
                "REMOVED" => RemovalStatus::Removed,
                "SKIP" => RemovalStatus::Skipped,
                "FAILED" => RemovalStatus::Failed,
                _ => return None,
            };
            Some(RemovalEntry {
                id: fields.next()?.to_string(),
                status,
                detail: fields.next().unwrap_or("").to_string(),
            })
        })
        .collect();
    PackageRemovalReport {
        target: target.to_string(),
        dry_run,
        entries,
        raw_output: output.to_string(),
        root_authenticated: false,
        cleanup_ok: false,
    }
}

fn tag_slice<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let start = xml.find(&needle)?;
    let rest = &xml[start..];
    let end = rest.find('>')?;
    Some(&rest[..=end])
}

fn xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn xml_element_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_string())
}

fn parse_certificate_end_date(output: &str) -> Option<NaiveDateTime> {
    let value = output.trim().strip_prefix("notAfter=")?;
    NaiveDateTime::parse_from_str(value, "%b %e %H:%M:%S %Y GMT").ok()
}

fn author_certificate_end_date(signature_xml: &str) -> Option<NaiveDateTime> {
    let encoded = xml_element_text(signature_xml, "X509Certificate")?;
    let der = STANDARD
        .decode(
            encoded
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .ok()?;
    let mut child = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-noout", "-enddate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(&der).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_certificate_end_date(std::str::from_utf8(&output.stdout).ok()?)
}

pub fn inspect_wgt(path: &Path) -> Result<WgtInfo, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut info = WgtInfo {
        path: path.display().to_string(),
        file_name: path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "widget.wgt".to_string()),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        ..Default::default()
    };
    if bytes.len() < 4 || &bytes[..2] != b"PK" {
        info.error = Some("not a WGT/ZIP archive (missing PK header)".to_string());
        return Ok(info);
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes))
        .map_err(|e| format!("open WGT archive {}: {e}", path.display()))?;
    info.entry_count = archive.len();
    let mut config_xml: Option<String> = None;
    let mut author_signature: Option<String> = None;
    let mut signed = false;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("read zip entry: {e}"))?;
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with("author-signature.xml") || lower.ends_with("signature1.xml") {
            signed = true;
        }
        if lower.ends_with("author-signature.xml") && entry.size() <= 256 * 1024 {
            let mut signature = String::new();
            if entry.read_to_string(&mut signature).is_ok() {
                author_signature = Some(signature);
            }
        }
        if (name == "config.xml" || lower.ends_with("/config.xml")) && config_xml.is_none() {
            let mut text = String::new();
            entry
                .read_to_string(&mut text)
                .map_err(|e| format!("read config.xml: {e}"))?;
            config_xml = Some(text);
        }
    }
    info.signed = signed;
    if let Some(expires) = author_signature
        .as_deref()
        .and_then(author_certificate_end_date)
    {
        info.author_cert_expires = Some(expires.to_string());
        info.author_cert_expired = Some(expires <= Utc::now().naive_utc());
    }
    let Some(xml) = config_xml else {
        info.error = Some("WGT has no config.xml manifest".to_string());
        return Ok(info);
    };
    if let Some(tag) = tag_slice(&xml, "widget") {
        info.version = xml_attr(tag, "version");
    }
    if let Some(tag) = tag_slice(&xml, "tizen:application") {
        info.app_id = xml_attr(tag, "id");
        info.package_id = xml_attr(tag, "package");
        info.required_version = xml_attr(tag, "required_version");
    }
    if info.package_id.is_none() {
        if let Some(tag) = tag_slice(&xml, "application") {
            info.app_id = info.app_id.or_else(|| xml_attr(tag, "id"));
            info.package_id = xml_attr(tag, "package");
        }
    }
    info.name = xml_element_text(&xml, "name");
    if info
        .package_id
        .as_deref()
        .map(|p| !valid_package_id(p))
        .unwrap_or(true)
        || info
            .app_id
            .as_deref()
            .map(|a| !valid_app_id(a))
            .unwrap_or(true)
    {
        info.error = Some("config.xml has a missing or invalid package/application id".to_string());
    }
    Ok(info)
}

pub fn signer_dir() -> PathBuf {
    config_dir().join("signer")
}

pub fn signer_script_path() -> PathBuf {
    signer_dir().join("sign.js")
}

pub fn private_dir() -> PathBuf {
    config_dir().join("private")
}

pub fn private_cert_path() -> PathBuf {
    private_dir().join("tizenbrewInstallerConfig.json")
}

pub fn signer_local_ready() -> bool {
    signer_script_path().is_file() && signer_dir().join("tizenjs/index.js").is_file()
}

pub fn signer_cert_ready() -> bool {
    private_cert_path().is_file()
}

fn unpack_signer_to(target_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("create {}: {e}", target_dir.display()))?;
    fs::write(target_dir.join("sign.js"), SIGNER_JS)
        .map_err(|e| format!("write bundled signer wrapper: {e}"))?;
    let tizen_dir = target_dir.join("tizenjs");
    if !tizen_dir.join("index.js").is_file() {
        let decoder = GzDecoder::new(TIZENJS_ARCHIVE);
        let mut archive = tar::Archive::new(decoder);
        archive
            .unpack(target_dir)
            .map_err(|e| format!("extract bundled tizen.js signer: {e}"))?;
    }
    if !tizen_dir.join("index.js").is_file() {
        return Err("bundled tizen.js signer did not extract correctly".to_string());
    }
    Ok(())
}

pub fn ensure_local_signer() -> Result<(), String> {
    if signer_local_ready() {
        return Ok(());
    }
    unpack_signer_to(&signer_dir())
}

pub fn detect_sign_command() -> Option<String> {
    if let Ok(cmd) = std::env::var("YKTVROOT_SIGN_COMMAND") {
        if !cmd.trim().is_empty() {
            return Some(cmd);
        }
    }
    if signer_cert_ready() && ensure_local_signer().is_ok() {
        return Some(format!(
            "node \"{}\" {{input}} {{output}}",
            signer_script_path().display()
        ));
    }
    None
}

pub fn provision_signer_from_tv(
    req: &RootRequest,
    runtime: &str,
    log: &mut dyn FnMut(&str),
) -> Result<String, String> {
    let script = r#"#!/bin/sh
CFG=/home/owner/share/tizenbrewInstallerConfig.json
if [ ! -r "$CFG" ]; then
  echo "YKTVROOT_CERT_MISSING"
  exit 0
fi
B64=""
for b in /usr/bin/base64 /bin/base64 base64; do
  if command -v "$b" >/dev/null 2>&1; then B64="$b"; break; fi
done
if [ -z "$B64" ]; then
  echo "YKTVROOT_CERT_NO_BASE64"
  exit 0
fi
"$B64" "$CFG" 2>/dev/null
"#;
    log(
        "Reading the TV's existing Samsung developer certificate bundle (contents stay private)...",
    );
    let proof = archive_root_exec(req, runtime, script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated while reading the certificate bundle".to_string());
    }
    let body = proof.command_output.trim();
    if body.starts_with("YKTVROOT_CERT_MISSING") {
        return Err(
            "TV has no readable /home/owner/share/tizenbrewInstallerConfig.json certificate bundle"
                .to_string(),
        );
    }
    if body.starts_with("YKTVROOT_CERT_NO_BASE64") {
        return Err("TV has no base64 utility to export the certificate bundle".to_string());
    }
    let encoded: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| "certificate bundle export was not valid base64".to_string())?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "certificate bundle is not valid JSON".to_string())?;
    for key in ["authorCert", "distributorCert", "password"] {
        let ok = value
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if !ok {
            return Err(format!(
                "certificate bundle is missing required field '{key}'"
            ));
        }
    }
    let dir = private_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = private_cert_path();
    fs::write(&path, &bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    ensure_local_signer()?;
    Ok(format!(
        "Certificate bundle provisioned locally ({} bytes, mode 0600), and the bundled signer was extracted. Secrets were not logged. Node.js is required to run the signer.",
        bytes.len()
    ))
}

fn shell_quote(s: &str) -> String {
    if cfg!(windows) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn shell_command(command: &str) -> Command {
    if cfg!(windows) {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", command]);
        cmd
    } else {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", command]);
        cmd
    }
}

pub fn sign_wgt(
    template: &str,
    input: &Path,
    output: Option<PathBuf>,
    log: &mut dyn FnMut(&str),
) -> Result<(WgtInfo, PathBuf), String> {
    if template.trim().is_empty() {
        return Err(
            "No WGT signing command configured. Add one in Settings or install an already-signed .wgt."
                .to_string(),
        );
    }
    if !input.is_file() {
        return Err(format!("input WGT not found: {}", input.display()));
    }
    let out = match output {
        Some(p) => p,
        None => {
            let dir = data_dir().join("signed");
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            let stem = input
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "widget".to_string());
            let stamp = Utc::now().format("%Y%m%d-%H%M%S");
            dir.join(format!("{stem}-signed-{stamp}.wgt"))
        }
    };
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(&out);
    let expanded = template
        .replace("{input}", &shell_quote(&input.to_string_lossy()))
        .replace("{output}", &shell_quote(&out.to_string_lossy()));
    log(&format!("Running host signer for {}", input.display()));
    log(&format!("Signer command: {expanded}"));
    let result = shell_command(&expanded)
        .output()
        .map_err(|e| format!("spawn signer: {e}"))?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    for line in stdout.lines().chain(stderr.lines()) {
        if !line.trim().is_empty() {
            log(&format!("signer: {line}"));
        }
    }
    if !result.status.success() {
        return Err(format!(
            "signer exited with {}: {}",
            result.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }
    if !out.is_file() {
        return Err(format!(
            "signer succeeded but did not write {}",
            out.display()
        ));
    }
    let info = inspect_wgt(&out)?;
    if info.error.is_some() {
        return Err(format!(
            "signed output is not a valid WGT: {}",
            info.error.unwrap_or_default()
        ));
    }
    Ok((info, out))
}

fn bracket_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    Some(rest[..end].to_string())
}

fn parse_quoted_pair(line: &str) -> Option<(String, String)> {
    let first = line.find('\'')?;
    let after_first = &line[first + 1..];
    let first_end = after_first.find('\'')?;
    let name = after_first[..first_end].trim().to_string();
    let rest = &after_first[first_end + 1..];
    let second = rest.find('\'')?;
    let after_second = &rest[second + 1..];
    let second_end = after_second.find('\'')?;
    let app_id = after_second[..second_end].trim().to_string();
    if name.is_empty() || app_id.is_empty() {
        return None;
    }
    Some((name, app_id))
}

fn parse_buxton_value(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((_, val)) = t.rsplit_once("String:") {
        let v = val.trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    if let Some((_, val)) = t.rsplit_once(" = ") {
        let v = val.trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

fn parse_foreground(text: &str) -> Option<String> {
    let t = text.trim();
    if let Some((_, rest)) = t.split_once(", value = ") {
        return Some(rest.split(" (").next().unwrap_or(rest).trim().to_string());
    }
    if let Some((_, rest)) = t.split_once("= ") {
        return Some(
            rest.split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string(),
        );
    }
    None
}

pub fn home_scan_script() -> String {
    r#"#!/bin/sh
# YKTVRoot Home & Apps read-only scan
set -u
echo "=== YKTVROOT_HOME_SCAN_BEGIN ==="
echo "=== PKGS_BEGIN ==="
if command -v pkgcmd >/dev/null 2>&1 || [ -x /usr/bin/pkgcmd ]; then
  echo -n "System" > /proc/self/attr/current 2>/dev/null || true
  pkgcmd -l 2>&1 | grep -E 'pkg_type \[(wgt|tpk|rpk)\]'
fi
echo "=== PKGS_END ==="
echo "=== APPS_BEGIN ==="
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
app_launcher -l 2>&1
echo "=== APPS_END ==="
echo "=== BUXTON_BEGIN ==="
echo -n "System" > /proc/self/attr/current 2>/dev/null || true
for layer in system user; do
  for key in db/appfw/home_appid db/appfw/startup_appid; do
    val=$(buxton2ctl get "$layer" "$key" 2>&1 | tr '\n' ' ')
    echo "$layer|$key|$val"
  done
done
val=$(buxton2ctl get system db/appfw/booting_appid_backup 2>&1 | tr '\n' ' ')
echo "system|db/appfw/booting_appid_backup|$val"
echo "=== BUXTON_END ==="
echo "=== HELPER_BEGIN ==="
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
/usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll query 2>&1
echo "=== HELPER_END ==="
echo "=== MISC_BEGIN ==="
vconftool get memory/appfw/current_fullscreen_appid 2>&1
echo "=== MISC_END ==="
echo "=== YKTVROOT_HOME_SCAN_END ==="
"#
    .to_string()
}

pub fn parse_home_scan(target: &str, output: &str) -> HomeState {
    let mut state = HomeState {
        target: target.to_string(),
        scanned_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        raw_output: output.to_string(),
        ..Default::default()
    };
    #[derive(PartialEq)]
    enum Section {
        None,
        Pkgs,
        Apps,
        Buxton,
        Helper,
        Misc,
    }
    let mut section = Section::None;
    for raw in output.lines() {
        let line = raw.trim();
        match line {
            "=== PKGS_BEGIN ===" => {
                section = Section::Pkgs;
                continue;
            }
            "=== PKGS_END ===" => {
                section = Section::None;
                continue;
            }
            "=== APPS_BEGIN ===" => {
                section = Section::Apps;
                continue;
            }
            "=== APPS_END ===" => {
                section = Section::None;
                continue;
            }
            "=== BUXTON_BEGIN ===" => {
                section = Section::Buxton;
                continue;
            }
            "=== BUXTON_END ===" => {
                section = Section::None;
                continue;
            }
            "=== HELPER_BEGIN ===" => {
                section = Section::Helper;
                continue;
            }
            "=== HELPER_END ===" => {
                section = Section::None;
                continue;
            }
            "=== MISC_BEGIN ===" => {
                section = Section::Misc;
                continue;
            }
            "=== MISC_END ===" => {
                section = Section::None;
                continue;
            }
            _ => {}
        }
        match section {
            Section::Pkgs => {
                if let Some(pkgid) = bracket_field(line, "pkgid [") {
                    state.packages.push(HomePackage {
                        id: pkgid,
                        kind: bracket_field(line, "pkg_type [").unwrap_or_default(),
                        name: bracket_field(line, "name [").unwrap_or_default(),
                        version: bracket_field(line, "version [").unwrap_or_default(),
                    });
                }
            }
            Section::Apps => {
                if let Some((name, app_id)) = parse_quoted_pair(line) {
                    state.apps.push(HomeApp { name, app_id });
                }
            }
            Section::Buxton => {
                let parts: Vec<&str> = line.split('|').collect();
                if parts.len() >= 3 {
                    let layer = parts[0];
                    let key = parts[1];
                    let val = parse_buxton_value(&parts[2..].join("|"));
                    match (layer, key) {
                        ("system", "db/appfw/home_appid") => state.home_appid_system = val,
                        ("user", "db/appfw/home_appid") => state.home_appid_user = val,
                        ("system", "db/appfw/startup_appid") => state.startup_appid_system = val,
                        ("user", "db/appfw/startup_appid") => state.startup_appid_user = val,
                        ("system", "db/appfw/booting_appid_backup") => {
                            state.booting_appid_backup = val
                        }
                        _ => {}
                    }
                }
            }
            Section::Helper => {
                if let Some((_, after)) = line.split_once("home_op=") {
                    let v = after.split_whitespace().next().unwrap_or("").trim();
                    if !v.is_empty() && !v.starts_with("ERR") {
                        state.home_op = Some(v.to_string());
                    }
                }
            }
            Section::Misc => {
                if let Some(v) = parse_foreground(line) {
                    if !v.is_empty() {
                        state.foreground_appid = Some(v);
                    }
                }
            }
            Section::None => {}
        }
    }

    let mut seen = std::collections::BTreeSet::new();
    state.apps.retain(|a| seen.insert(a.app_id.clone()));
    state
}

pub fn perform_home_scan(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(HomeState, RootProof), String> {
    let req = with_home_helper(req);
    let script = home_scan_script();
    let proof = archive_root_exec(&req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated during Home & Apps scan".to_string());
    }
    let mut state = parse_home_scan(target, &proof.command_output);
    state.root_verified = proof.authenticated_root;
    state.cleanup_ok = proof.cleanup.all_absent();
    Ok((state, proof))
}

fn build_install_script(package_id: &str, app_id: &str) -> String {
    format!(
        r#"#!/bin/sh
# YKTVRoot signed WGT installer
set -u
PACKAGE="{package_id}"
APPID="{app_id}"
WGT="__YKTVROOT_STAGING__/install.wgt"
echo "=== YKTVROOT_INSTALL_BEGIN ==="
echo -n "System" > /proc/self/attr/current 2>/dev/null || true
echo "WGT_SIZE=$(wc -c < "$WGT" 2>/dev/null | tr -d ' ')"
/usr/bin/pkgcmd -i -t wgt -p "$WGT" --global 2>&1
echo "PKGCMD_RC=$?"
echo "=== VERIFY_BEGIN ==="
PKG_FOUND=$(/usr/bin/pkgcmd -l 2>&1 | grep -c -i -F "pkgid [$PACKAGE]")
echo "PKG_FOUND=$PKG_FOUND"
PKG_LINE=$(/usr/bin/pkgcmd -l 2>&1 | grep -i -F "pkgid [$PACKAGE]" | tail -n 1)
echo "PKG_LINE=$PKG_LINE"
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
APP_FOUND=$(app_launcher -l 2>&1 | grep -c -F "$APPID")
echo "APP_FOUND=$APP_FOUND"
APP_LINE=$(app_launcher -l 2>&1 | grep -F "$APPID" | tail -n 1)
echo "APP_LINE=$APP_LINE"
echo "=== VERIFY_END ==="
echo "=== YKTVROOT_INSTALL_END ==="
"#
    )
}

fn parse_key_values(output: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in output.lines() {
        let t = line.trim();
        let Some((key, val)) = t.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !key.is_empty() {
            map.insert(key.to_string(), val.trim().to_string());
        }
    }
    map
}

pub fn perform_install_wgt(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    local_wgt: &Path,
    log: &mut dyn FnMut(&str),
) -> Result<(WgtInstallResult, RootProof), String> {
    let info = inspect_wgt(local_wgt)?;
    if let Some(err) = &info.error {
        return Err(format!("invalid WGT: {err}"));
    }
    let package_id = info
        .package_id
        .clone()
        .ok_or_else(|| "WGT has no package id in config.xml".to_string())?;
    let app_id = info
        .app_id
        .clone()
        .ok_or_else(|| "WGT has no application id in config.xml".to_string())?;
    let bytes = fs::read(local_wgt).map_err(|e| format!("read {}: {e}", local_wgt.display()))?;
    log(&format!(
        "WGT: {} ({} bytes, sha256 {})",
        info.file_name, info.size_bytes, info.sha256
    ));
    log(&format!(
        "Manifest: name={:?} version={:?} package={} app={} signed={}",
        info.name, info.version, package_id, app_id, info.signed
    ));
    if !info.signed {
        log("warning: WGT has no author/distributor signature files; pkgcmd will likely reject it");
    }
    if info.author_cert_expired == Some(true) {
        log("warning: WGT author certificate is expired; sign with a current certificate before installation");
    }
    let mut req = req.clone();
    req.uploads.push(UploadFile {
        remote_name: "install.wgt".to_string(),
        bytes,
    });
    req.output_timeout_s = req.output_timeout_s.max(req.launch_timeout_s).max(90);
    let script = build_install_script(&package_id, &app_id);
    let proof = archive_root_exec(&req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated during WGT install".to_string());
    }
    let kv = parse_key_values(&proof.command_output);
    let pkg_found = kv
        .get("PKG_FOUND")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let app_found = kv
        .get("APP_FOUND")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let pkgcmd_rc = kv.get("PKGCMD_RC").and_then(|v| v.parse::<i32>().ok());
    let installed = pkg_found > 0 || proof.command_output.contains("val[ok]");
    let result = WgtInstallResult {
        target: target.to_string(),
        package_id,
        app_id,
        local_path: local_wgt.display().to_string(),
        sha256: info.sha256,
        size_bytes: info.size_bytes,
        installed,
        verified: pkg_found > 0,
        pkg_found,
        app_found,
        pkgcmd_rc,
        raw_output: proof.command_output.clone(),
        root_authenticated: proof.authenticated_root,
        cleanup_ok: proof.cleanup.all_absent(),
    };
    Ok((result, proof))
}

fn build_removal_script(packages: &[HomePackage], dry_run: bool) -> String {
    let ids = packages
        .iter()
        .map(|pkg| pkg.id.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    r#"#!/bin/sh
set -u
echo '=== YKTVROOT_PACKAGE_REMOVAL_BEGIN ==='
echo -n User > /proc/self/attr/current 2>/dev/null || true
home_values=$(/usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll query 2>/dev/null | sed -n 's/.*home_op=//p')
echo -n System > /proc/self/attr/current 2>/dev/null || true
for layer in system user; do
  for key in db/appfw/home_appid db/appfw/startup_appid; do
    value=$(buxton2ctl get "$layer" "$key" 2>/dev/null | sed -n 's/.*String: //p')
    [ -z "$value" ] || home_values="$home_values $value"
  done
done
backup_home=$(buxton2ctl get system db/appfw/booting_appid_backup 2>/dev/null | sed -n 's/.*String: //p')
[ -z "$backup_home" ] || home_values="$home_values $backup_home"
if [ -z "$home_values" ]; then
  echo 'FATAL|home assignment unavailable'
  exit 1
fi
if ! command -v pkginfo >/dev/null 2>&1 || ! command -v pkgcmd >/dev/null 2>&1; then
  echo 'FATAL|package tools unavailable'
  exit 1
fi
while IFS= read -r pkg; do
  [ -z "$pkg" ] && continue
  case "$pkg" in
    *[!A-Za-z0-9._-]*|com.samsung.tv.csfs|org.tizen.*|com.samsung.tv.coba.*|com.samsung.tv.home.*|*display-manager*|*drm*|*launcher*)
      echo "SKIP|$pkg|core or invalid package"; continue ;;
  esac
  active=0
  for app in $home_values; do
    case "$app" in "$pkg"|"$pkg".*) active=1 ;; esac
  done
  if [ "$active" -eq 1 ]; then
    echo "SKIP|$pkg|active Home or startup"; continue
  fi
  if ! pkgcmd -l 2>/dev/null | grep -F -q "pkgid [$pkg]"; then
    echo "SKIP|$pkg|already absent"; continue
  fi
  metadata=$(pkginfo --pkg "$pkg" 2>&1)
  if ! printf '%s\n' "$metadata" | grep -Eiq '^[[:space:]]*Removable:[[:space:]]*1([[:space:]]|$)' ||
     ! printf '%s\n' "$metadata" | grep -Eiq '^[[:space:]]*Preload:[[:space:]]*0([[:space:]]|$)' ||
     ! printf '%s\n' "$metadata" | grep -Eiq '^[[:space:]]*Readonly:[[:space:]]*0([[:space:]]|$)' ||
     ! printf '%s\n' "$metadata" | grep -Eiq '^[[:space:]]*system:[[:space:]]*0([[:space:]]|$)'; then
    echo "SKIP|$pkg|TV marks package as preloaded, protected, or metadata is unavailable"; continue
  fi
  if [ '__DRY_RUN__' = 1 ]; then
    echo "WOULD_REMOVE|$pkg|TV reports removable"; continue
  fi
  pkgcmd -u -n "$pkg" >/dev/null 2>&1
  rc=$?
  if pkgcmd -l 2>/dev/null | grep -F -q "pkgid [$pkg]"; then
    echo "FAILED|$pkg|pkgcmd rc=$rc, package remains"
  else
    echo "REMOVED|$pkg|verified absent"
  fi
done <<'YKTVROOT_PACKAGE_IDS'
__PACKAGE_IDS__
YKTVROOT_PACKAGE_IDS
echo '=== YKTVROOT_PACKAGE_REMOVAL_END ==='
"#
    .replace("__PACKAGE_IDS__", &ids)
    .replace("__DRY_RUN__", if dry_run { "1" } else { "0" })
}

pub fn perform_remove_packages(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    state: &HomeState,
    ids: &[String],
    dry_run: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(PackageRemovalReport, RootProof), String> {
    if state.target != target {
        return Err("package scan belongs to a different TV".to_string());
    }
    let selected = selected_removable_packages(state, ids)?;
    let mut req = with_home_helper(req);
    req.output_timeout_s = req.output_timeout_s.max(120);
    let script = build_removal_script(&selected, dry_run);
    let proof = archive_root_exec(&req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated during package removal".to_string());
    }
    if !proof
        .command_output
        .contains("=== YKTVROOT_PACKAGE_REMOVAL_END ===")
    {
        return Err(format!(
            "package removal did not complete: {}",
            proof.command_output
        ));
    }
    let mut report = parse_removal_output(target, dry_run, &proof.command_output);
    if !report
        .entries
        .iter()
        .map(|entry| &entry.id)
        .eq(selected.iter().map(|pkg| &pkg.id))
    {
        return Err("package removal returned an incomplete result".to_string());
    }
    report.root_authenticated = true;
    report.cleanup_ok = proof.cleanup.all_absent();
    Ok((report, proof))
}

fn build_set_home_script(target_app: &str, set_startup: bool) -> String {
    let startup = if set_startup { "1" } else { "0" };
    format!(
        r#"#!/bin/sh
# YKTVRoot Home assignment: native main app-control operation + buxton keys
set -u
TARGET="{target_app}"
SET_STARTUP={startup}
echo "=== YKTVROOT_HOME_SET_BEGIN ==="
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
echo "=== eligibility ==="
/usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll eligible "$TARGET" 2>&1
echo "=== query_before ==="
QUERY=$(/usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll query 2>&1)
echo "$QUERY"
CURRENT=$(printf '%s\n' "$QUERY" | sed -n 's/.*home_op=//p' | head -n 1 | tr -d '\r')
if [ -z "$CURRENT" ]; then
  echo "HOME_SET_FAILED=no-current-home"
  exit 1
fi
echo "CURRENT_HOME=$CURRENT"
echo "=== set_native ==="
if /usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll set "$CURRENT" "$TARGET" 2>&1; then
  echo "NATIVE_SET_OK=1"
else
  echo "NATIVE_SET_OK=0"
  exit 1
fi
echo "=== set_buxton ==="
echo -n "System" > /proc/self/attr/current 2>/dev/null || true
buxton2ctl set-string system db/appfw/home_appid "$TARGET" 2>&1
echo "SET_HOME_SYSTEM_RC=$?"
buxton2ctl set-string user db/appfw/home_appid "$TARGET" 2>&1
echo "SET_HOME_USER_RC=$?"
if [ "$SET_STARTUP" = "1" ]; then
  buxton2ctl set-string system db/appfw/startup_appid "$TARGET" 2>&1
  echo "SET_STARTUP_SYSTEM_RC=$?"
  buxton2ctl set-string user db/appfw/startup_appid "$TARGET" 2>&1
  echo "SET_STARTUP_USER_RC=$?"
fi
echo "=== readback_buxton ==="
for layer in system user; do
  echo "$layer|db/appfw/home_appid|$(buxton2ctl get "$layer" db/appfw/home_appid 2>&1 | tr '\n' ' ')"
  echo "$layer|db/appfw/startup_appid|$(buxton2ctl get "$layer" db/appfw/startup_appid 2>&1 | tr '\n' ' ')"
done
echo "system|db/appfw/booting_appid_backup|$(buxton2ctl get system db/appfw/booting_appid_backup 2>&1 | tr '\n' ' ')"
echo "=== query_after ==="
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
/usr/bin/dotnet __YKTVROOT_STAGING__/HomeRouting.dll query 2>&1
echo "=== YKTVROOT_HOME_SET_END ==="
"#
    )
}

pub fn parse_home_set_result(
    target: &str,
    target_app: &str,
    set_startup: bool,
    output: &str,
) -> HomeSetResult {
    let kv = parse_key_values(output);
    let mut result = HomeSetResult {
        target: target.to_string(),
        target_app: target_app.to_string(),
        set_startup,
        raw_output: output.to_string(),
        ..Default::default()
    };
    result.native_set_ok = kv.get("NATIVE_SET_OK").map(|v| v == "1").unwrap_or(false);

    let mut section = "";
    for raw in output.lines() {
        let line = raw.trim();
        match line {
            "=== query_before ===" => {
                section = "before";
                continue;
            }
            "=== set_native ===" => {
                section = "";
                continue;
            }
            "=== readback_buxton ===" => {
                section = "readback";
                continue;
            }
            "=== query_after ===" => {
                section = "after";
                continue;
            }
            "=== YKTVROOT_HOME_SET_END ===" => {
                section = "";
                continue;
            }
            _ => {}
        }
        if (section == "before" || section == "after") && line.contains("home_op=") {
            if let Some((_, after)) = line.split_once("home_op=") {
                let v = after.split_whitespace().next().unwrap_or("").trim();
                if !v.is_empty() {
                    if section == "before" {
                        result.home_op_before = Some(v.to_string());
                    } else {
                        result.home_op_after = Some(v.to_string());
                    }
                }
            }
        }
        if section == "readback" {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 3 {
                let val = parse_buxton_value(&parts[2..].join("|"));
                match (parts[0], parts[1]) {
                    ("system", "db/appfw/home_appid") => result.home_appid_system = val,
                    ("user", "db/appfw/home_appid") => result.home_appid_user = val,
                    ("system", "db/appfw/startup_appid") => result.startup_appid_system = val,
                    ("user", "db/appfw/startup_appid") => result.startup_appid_user = val,
                    ("system", "db/appfw/booting_appid_backup") => {
                        result.booting_appid_backup = val
                    }
                    _ => {}
                }
            }
        }
    }
    let home_ok = result.home_op_after.as_deref() == Some(target_app)
        && result.home_appid_system.as_deref() == Some(target_app)
        && result.home_appid_user.as_deref() == Some(target_app);
    let startup_ok = !set_startup
        || (result.startup_appid_system.as_deref() == Some(target_app)
            && result.startup_appid_user.as_deref() == Some(target_app));
    result.success = result.native_set_ok && home_ok && startup_ok;
    result
}

pub fn perform_set_home(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    target_app: &str,
    set_startup: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(HomeSetResult, RootProof), String> {
    if !valid_app_id(target_app) {
        return Err(format!("invalid application id '{target_app}'"));
    }
    let req = with_home_helper(req);
    let script = build_set_home_script(target_app, set_startup);
    log(&format!(
        "Setting TV Home to {target_app} (startup={set_startup})..."
    ));
    let proof = archive_root_exec(&req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated while changing Home".to_string());
    }
    let mut result = parse_home_set_result(target, target_app, set_startup, &proof.command_output);
    result.root_authenticated = proof.authenticated_root;
    result.cleanup_ok = proof.cleanup.all_absent();
    result.success = result.success && result.root_authenticated && result.cleanup_ok;
    Ok((result, proof))
}

fn build_launch_script(app_id: &str) -> String {
    format!(
        r#"#!/bin/sh
set -u
echo "=== YKTVROOT_LAUNCH_APP_BEGIN ==="
echo -n "User" > /proc/self/attr/current 2>/dev/null || true
/usr/bin/app_launcher -s "{app_id}" 2>&1
echo "LAUNCH_RC=$?"
sleep 1
vconftool get memory/appfw/current_fullscreen_appid 2>&1
echo "=== YKTVROOT_LAUNCH_APP_END ==="
"#
    )
}

pub fn perform_launch_app(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    app_id: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(AppLaunchResult, RootProof), String> {
    if !valid_app_id(app_id) {
        return Err(format!("invalid application id '{app_id}'"));
    }
    let script = build_launch_script(app_id);
    log(&format!("Launching app {app_id} on the TV..."));
    let proof = archive_root_exec(req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated while launching app".to_string());
    }
    let kv = parse_key_values(&proof.command_output);
    let launch_rc = kv.get("LAUNCH_RC").and_then(|v| v.parse::<i32>().ok());
    let mut foreground_appid = None;
    for line in proof.command_output.lines() {
        if line.contains("current_fullscreen_appid") || line.contains("value = ") {
            foreground_appid = parse_foreground(line);
        }
    }
    let result = AppLaunchResult {
        target: target.to_string(),
        app_id: app_id.to_string(),
        launch_rc,
        foreground_appid,
        raw_output: proof.command_output.clone(),
        root_authenticated: proof.authenticated_root,
        cleanup_ok: proof.cleanup.all_absent(),
    };
    Ok((result, proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_home_scan_sections() {
        let out = r#"=== YKTVROOT_HOME_SCAN_BEGIN ===
=== PKGS_BEGIN ===
  system apps	pkg_type [wgt]	pkgid [CoastLnchr]	name [Coast Launcher]	version [0.2.0]	storage [internal]
  system apps	pkg_type [tpk]	pkgid [com.samsung.tv.csfs]	name [csfs]	version [1.0]	storage [internal]
=== PKGS_END ===
=== APPS_BEGIN ===
	Application List for user 0
	'Coast Launcher'	 'CoastLnchr.Coast'
	'csfs'	 'com.samsung.tv.csfs'
=== APPS_END ===
=== BUXTON_BEGIN ===
system|db/appfw/home_appid|[system] db/appfw/home_appid = String: CoastLnchr.Coast
user|db/appfw/home_appid|[user] db/appfw/home_appid = String: CoastLnchr.Coast
system|db/appfw/startup_appid|[system] db/appfw/startup_appid = String: CoastLnchr.Coast
user|db/appfw/startup_appid|[user] db/appfw/startup_appid = String: CoastLnchr.Coast
system|db/appfw/booting_appid_backup|[system] db/appfw/booting_appid_backup = String: CoastLnchr.Coast
=== BUXTON_END ===
=== HELPER_BEGIN ===
uid=5001 home_op=CoastLnchr.Coast
=== HELPER_END ===
=== MISC_BEGIN ===
memory/appfw/current_fullscreen_appid, value = CoastLnchr.Coast (String)
=== MISC_END ===
"#;
        let s = parse_home_scan("192.0.2.5", out);
        assert_eq!(s.packages.len(), 2);
        assert_eq!(s.apps.len(), 2);
        assert_eq!(s.apps[0].name, "Coast Launcher");
        assert_eq!(s.apps[0].app_id, "CoastLnchr.Coast");
        assert_eq!(s.home_op.as_deref(), Some("CoastLnchr.Coast"));
        assert_eq!(s.home_appid_system.as_deref(), Some("CoastLnchr.Coast"));
        assert_eq!(s.current_startup(), "CoastLnchr.Coast");
        assert_eq!(s.foreground_appid.as_deref(), Some("CoastLnchr.Coast"));
        assert_eq!(s.wgt_packages().len(), 1);
    }

    #[test]
    fn parses_home_set_readback() {
        let out = r#"=== query_before ===
uid=5001 home_op=CoastLnchr.Coast
=== set_native ===
before=CoastLnchr.Coast
verified=YKTVLaunch.YKTV
NATIVE_SET_OK=1
=== readback_buxton ===
system|db/appfw/home_appid|[system] db/appfw/home_appid = String: YKTVLaunch.YKTV
user|db/appfw/home_appid|[user] db/appfw/home_appid = String: YKTVLaunch.YKTV
system|db/appfw/startup_appid|[system] db/appfw/startup_appid = String: YKTVLaunch.YKTV
user|db/appfw/startup_appid|[user] db/appfw/startup_appid = String: YKTVLaunch.YKTV
system|db/appfw/booting_appid_backup|[system] db/appfw/booting_appid_backup = String: YKTVLaunch.YKTV
=== query_after ===
uid=5001 home_op=YKTVLaunch.YKTV
=== YKTVROOT_HOME_SET_END ===
"#;
        let r = parse_home_set_result("192.0.2.5", "YKTVLaunch.YKTV", true, out);
        assert_eq!(r.home_op_before.as_deref(), Some("CoastLnchr.Coast"));
        assert_eq!(r.home_op_after.as_deref(), Some("YKTVLaunch.YKTV"));
        assert!(r.native_set_ok);
        assert!(r.success);
        assert_eq!(r.home_appid_system.as_deref(), Some("YKTVLaunch.YKTV"));
        assert_eq!(r.startup_appid_user.as_deref(), Some("YKTVLaunch.YKTV"));
    }

    #[test]
    fn validators_reject_shell_metacharacters() {
        assert!(valid_app_id("CoastLnchr.Coast"));
        assert!(valid_app_id("xvvl3S1TT1.TizenTubeStandalone"));
        assert!(!valid_app_id("foo;rm -rf /"));
        assert!(!valid_app_id("foo bar"));
        assert!(valid_package_id("CoastLnchr"));
        assert!(!valid_package_id("../etc"));
    }

    #[test]
    fn removal_selection_rejects_core_active_and_unknown_packages() {
        let state = HomeState {
            packages: vec![
                HomePackage {
                    id: "com.samsung.health".into(),
                    kind: "wgt".into(),
                    ..Default::default()
                },
                HomePackage {
                    id: "com.samsung.tv.csfs".into(),
                    kind: "tpk".into(),
                    ..Default::default()
                },
                HomePackage {
                    id: "CoastLnchr".into(),
                    kind: "wgt".into(),
                    ..Default::default()
                },
            ],
            home_op: Some("CoastLnchr.Coast".into()),
            startup_appid_system: Some("CoastLnchr.Coast".into()),
            ..Default::default()
        };
        let selected = selected_removable_packages(&state, &["com.samsung.health".into()]).unwrap();
        assert_eq!(selected[0].id, "com.samsung.health");
        for id in [
            "com.samsung.tv.csfs",
            "CoastLnchr",
            "not.installed",
            "bad;id",
        ] {
            assert!(
                selected_removable_packages(&state, &[id.into()]).is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn removal_report_distinguishes_preview_success_and_refusal() {
        let output = "WOULD_REMOVE|com.samsung.health|removable\nREMOVED|user.app|verified absent\nSKIP|protected.app|preloaded\nFAILED|other.app|pkgcmd rc=4\n";
        let report = parse_removal_output("192.0.2.5", true, output);
        assert_eq!(report.entries.len(), 4);
        assert_eq!(report.entries[0].status, RemovalStatus::WouldRemove);
        assert_eq!(report.entries[1].status, RemovalStatus::Removed);
        assert_eq!(report.entries[2].status, RemovalStatus::Skipped);
        assert_eq!(report.entries[3].status, RemovalStatus::Failed);
    }

    #[test]
    fn removal_script_checks_backup_home_assignment() {
        let script = build_removal_script(
            &[HomePackage {
                id: "user.app".into(),
                ..Default::default()
            }],
            true,
        );
        assert!(script.contains("db/appfw/booting_appid_backup"));
    }

    #[test]
    fn bundled_signer_extracts() {
        let tmp = tempfile::tempdir().unwrap();
        unpack_signer_to(tmp.path()).unwrap();
        assert!(tmp.path().join("sign.js").is_file());
        assert!(tmp.path().join("tizenjs/index.js").is_file());
        assert!(tmp.path().join("tizenjs/LICENSE").is_file());
        assert!(tmp
            .path()
            .join("tizenjs/node_modules/jszip/package.json")
            .is_file());
    }

    #[test]
    fn xml_helpers_work() {
        let xml = r#"<widget id="x" version="0.2.0"><tizen:application id="CoastLnchr.Coast" package="CoastLnchr" required_version="9.0"/><name>Coast Launcher</name></widget>"#;
        let tag = tag_slice(xml, "widget").unwrap();
        assert_eq!(xml_attr(tag, "version").as_deref(), Some("0.2.0"));
        let app = tag_slice(xml, "tizen:application").unwrap();
        assert_eq!(xml_attr(app, "package").as_deref(), Some("CoastLnchr"));
        assert_eq!(xml_attr(app, "id").as_deref(), Some("CoastLnchr.Coast"));
        assert_eq!(
            xml_element_text(xml, "name").as_deref(),
            Some("Coast Launcher")
        );
    }

    #[test]
    fn inspect_wgt_reads_manifest_and_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.wgt");
        let file = fs::File::create(&path).unwrap();
        let mut zipw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        zipw.start_file("config.xml", opts).unwrap();
        zipw.write_all(br#"<widget version="1.2.3"><tizen:application id="Demo.App" package="Demo" required_version="9.0"/><name>Demo Home</name></widget>"#).unwrap();
        zipw.start_file("author-signature.xml", opts).unwrap();
        zipw.write_all(b"<sig/>").unwrap();
        zipw.finish().unwrap();
        let info = inspect_wgt(&path).unwrap();
        assert_eq!(info.package_id.as_deref(), Some("Demo"));
        assert_eq!(info.app_id.as_deref(), Some("Demo.App"));
        assert_eq!(info.name.as_deref(), Some("Demo Home"));
        assert_eq!(info.version.as_deref(), Some("1.2.3"));
        assert!(info.signed);
        assert!(info.error.is_none());
    }

    #[test]
    fn author_certificate_end_date_parses_openssl_output() {
        let date = parse_certificate_end_date("notAfter=Dec 26 22:36:33 2026 GMT\n").unwrap();
        assert_eq!(date.to_string(), "2026-12-26 22:36:33");
    }
}
