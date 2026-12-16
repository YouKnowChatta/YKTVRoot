use crate::model::{
    firmware_allows, firmware_is_known, DeviceInfo, DeviceProfile, MethodChoice, ProfileStatus,
};
use crate::telemetry::{default_group_ids, normalize_group_ids};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "yktvroot";
pub const EMBEDDED_PAYLOAD: &[u8] =
    include_bytes!("../assets/payloads/common/SamsungTvArchiveRoot.dll");
pub const EMBEDDED_PAYLOAD_SHA256: &str =
    "a8dc212eaf394f4d4cb4eab384f105cd292431b5e86166e5b28f9a56b6bf51b1";
pub const DEFAULT_PROFILE_ID: &str = "samsung-tizen9-u8000f";
pub const GENERIC_PROFILE_ID: &str = "samsung-tizen-generic";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppConfig {
    pub host: String,
    pub host_ip: String,
    pub api_port: u16,
    pub sdb_port: u16,
    pub sdb_path: String,
    pub payload_path: String,
    pub profile: String,
    pub telemetry_groups: Option<Vec<String>>,
    pub sign_command: String,
    pub request_timeout_ms: u64,
    pub launch_timeout_s: u64,
    pub verify_cleanup: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            host_ip: String::new(),
            api_port: 8001,
            sdb_port: 26101,
            sdb_path: String::new(),
            payload_path: String::new(),
            profile: "auto".to_string(),
            telemetry_groups: None,
            sign_command: String::new(),
            request_timeout_ms: 2500,
            launch_timeout_s: 150,
            verify_cleanup: true,
        }
    }
}

impl AppConfig {
    pub fn with_env_defaults(mut self) -> Self {
        if let Ok(host) = std::env::var("YKTVROOT_TV_HOST") {
            if !host.trim().is_empty() {
                self.host = host.trim().to_string();
            }
        }
        if let Ok(sdb) = std::env::var("SDB") {
            if !sdb.trim().is_empty() {
                self.sdb_path = sdb.trim().to_string();
            }
        }
        self
    }

    pub fn selected_groups(&self) -> Vec<String> {
        match &self.telemetry_groups {
            Some(groups) => normalize_group_ids(groups),
            None => default_group_ids(),
        }
    }

    pub fn resolved_host_ip(&self) -> String {
        if !self.host_ip.trim().is_empty() {
            return self.host_ip.trim().to_string();
        }
        route_local_ip(&self.host).unwrap_or_else(|| "127.0.0.1".to_string())
    }

    pub fn payload_path_opt(&self) -> Option<PathBuf> {
        let p = self.payload_path.trim();
        if p.is_empty() {
            None
        } else {
            Some(PathBuf::from(p))
        }
    }

    pub fn payload_source_label(&self) -> String {
        match self.payload_path_opt() {
            Some(p) => p.display().to_string(),
            None => "embedded SamsungTvArchiveRoot.dll (Unlicense)".to_string(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
}

pub fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
}

pub fn undo_dir() -> PathBuf {
    data_dir().join("undo")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.toml")
}

pub fn external_profiles_dir() -> PathBuf {
    config_dir().join("profiles")
}

pub fn load_config() -> AppConfig {
    let path = config_path();
    match fs::read_to_string(&path) {
        Ok(text) => toml::from_str::<AppConfig>(&text)
            .map(|c| c.with_env_defaults())
            .unwrap_or_else(|e| {
                eprintln!(
                    "warning: could not parse {}: {e}; using defaults",
                    path.display()
                );
                AppConfig::default().with_env_defaults()
            }),
        Err(_) => AppConfig::default().with_env_defaults(),
    }
}

pub fn save_config(config: &AppConfig) -> Result<(), String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let text = toml::to_string_pretty(config).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn builtin_profiles() -> Vec<DeviceProfile> {
    let mut out = Vec::new();
    for raw in [
        include_str!("../profiles/samsung_tizen9_u8000f.toml"),
        include_str!("../profiles/samsung_tizen_generic.toml"),
    ] {
        match toml::from_str::<DeviceProfile>(raw) {
            Ok(p) => out.push(p),
            Err(e) => eprintln!("warning: embedded profile parse failed: {e}"),
        }
    }
    out
}

fn profile_sort_key(p: &DeviceProfile) -> (u8, &str) {
    let rank = match p.status {
        ProfileStatus::Verified => 0,
        ProfileStatus::Compatible => 1,
        ProfileStatus::Experimental => 2,
    };
    (rank, p.id.as_str())
}

pub fn load_profiles() -> Vec<DeviceProfile> {
    let mut profiles = builtin_profiles();
    let dir = external_profiles_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut external = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            match fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| toml::from_str::<DeviceProfile>(&text).map_err(|e| e.to_string()))
            {
                Ok(p) => external.push(p),
                Err(e) => eprintln!("warning: profile {} ignored: {e}", path.display()),
            }
        }

        let mut merged: BTreeMap<String, DeviceProfile> =
            profiles.into_iter().map(|p| (p.id.clone(), p)).collect();
        for p in external {
            merged.insert(p.id.clone(), p);
        }
        profiles = merged.into_values().collect();
    }
    profiles.sort_by(|a, b| profile_sort_key(a).cmp(&profile_sort_key(b)));
    profiles
}

fn firmware_score(profile: &DeviceProfile, device: &DeviceInfo) -> Option<i32> {
    if !profile.matches_model(device) {
        return None;
    }
    if profile.firmware_contains.is_empty() {
        return Some(0);
    }
    if !firmware_is_known(device) {
        return Some(-2);
    }
    if firmware_allows(&profile.firmware_contains, device) {
        Some(4)
    } else {
        None
    }
}

fn profile_score(profile: &DeviceProfile, device: &DeviceInfo) -> Option<i32> {
    if profile.is_generic() || !profile.matches_model(device) {
        return None;
    }
    let fw = firmware_score(profile, device)?;
    let mut score = fw;
    let model_name = device.model_name.as_deref().unwrap_or_default();
    let internal = device.model.as_deref().unwrap_or_default();
    let exact_model = profile
        .models
        .iter()
        .any(|m| !m.is_empty() && m.eq_ignore_ascii_case(model_name));
    let exact_internal = profile
        .internal_models
        .iter()
        .any(|m| !m.is_empty() && m.eq_ignore_ascii_case(internal))
        || profile
            .models
            .iter()
            .any(|m| !internal.is_empty() && m.eq_ignore_ascii_case(internal));
    if exact_model {
        score += 10;
    }
    if exact_internal {
        score += 8;
    }
    score += match profile.status {
        ProfileStatus::Verified => 6,
        ProfileStatus::Compatible => 3,
        ProfileStatus::Experimental => 0,
    };
    Some(score)
}

pub fn matching_profiles<'a>(
    config: &AppConfig,
    profiles: &'a [DeviceProfile],
    device: &DeviceInfo,
) -> Vec<&'a DeviceProfile> {
    let requested = config.profile.trim();
    if !requested.is_empty() && !requested.eq_ignore_ascii_case("auto") {
        return profiles.iter().filter(|p| p.id == requested).collect();
    }
    let mut specific: Vec<(i32, &DeviceProfile)> = profiles
        .iter()
        .filter_map(|p| profile_score(p, device).map(|s| (s, p)))
        .collect();
    specific.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| profile_sort_key(a.1).cmp(&profile_sort_key(b.1)))
    });
    if !specific.is_empty() {
        return specific.into_iter().map(|(_, p)| p).collect();
    }
    if device.is_tizen() {
        if let Some(p) = profiles.iter().find(|p| p.is_generic()) {
            return vec![p];
        }
    }
    Vec::new()
}

pub fn resolve_profile<'a>(
    config: &AppConfig,
    profiles: &'a [DeviceProfile],
    device: Option<&DeviceInfo>,
) -> (Option<&'a DeviceProfile>, String) {
    let requested = config.profile.trim();
    if !requested.is_empty() && !requested.eq_ignore_ascii_case("auto") {
        if let Some(p) = profiles.iter().find(|p| p.id == requested) {
            return (Some(p), format!("Manually selected profile '{}'.", p.name));
        }
        return (
            None,
            format!("Configured profile '{requested}' was not found."),
        );
    }

    let Some(device) = device else {
        return (
            None,
            "TV did not answer, so no profile could be matched.".to_string(),
        );
    };

    let candidates = matching_profiles(config, profiles, device);
    if let Some(top) = candidates.first() {
        if top.is_generic() {
            return (
                Some(top),
                format!(
                    "Tizen detected on untried model '{}'; using the generic experimental profile.",
                    device.display_model()
                ),
            );
        }
        let fw_note = if !top.firmware_contains.is_empty() {
            if firmware_is_known(device) {
                format!(", firmware matched {:?}", top.firmware_contains)
            } else {
                ", firmware Unknown (version-specific profile tried cautiously)".to_string()
            }
        } else {
            String::new()
        };
        let more = if candidates.len() > 1 {
            format!(
                "; {} matching profile(s) contribute root methods",
                candidates.len()
            )
        } else {
            String::new()
        };
        return (
            Some(top),
            format!(
                "Matched model '{}' (internal '{}'){fw_note}{more}.",
                device.display_model(),
                device.model.as_deref().unwrap_or("?")
            ),
        );
    }
    (None, "No profile matches this device.".to_string())
}

pub fn build_method_choices(
    config: &AppConfig,
    profiles: &[DeviceProfile],
    device: Option<&DeviceInfo>,
) -> Vec<MethodChoice> {
    let Some(device) = device else {
        if let (Some(p), _) = resolve_profile(config, profiles, None) {
            return p
                .effective_methods()
                .into_iter()
                .map(|m| MethodChoice {
                    id: m.id,
                    runtime: m.runtime,
                    payload: m.payload,
                    priority: m.priority,
                    profile_id: p.id.clone(),
                    profile_name: p.name.clone(),
                    profile_status: p.status,
                    firmware_contains: m.firmware_contains,
                    notes: m.notes,
                })
                .collect();
        }
        return Vec::new();
    };

    let matching = matching_profiles(config, profiles, device);
    let mut rows: Vec<(u8, u32, i32, MethodChoice)> = Vec::new();
    for p in matching {
        let score = profile_score(p, device).unwrap_or(0);
        let status_rank = match p.status {
            ProfileStatus::Verified => 0u8,
            ProfileStatus::Compatible => 1,
            ProfileStatus::Experimental => 2,
        };
        for m in p.effective_methods() {
            if !firmware_allows(&m.firmware_contains, device) {
                continue;
            }
            rows.push((
                status_rank,
                m.priority,
                -score,
                MethodChoice {
                    id: m.id,
                    runtime: m.runtime,
                    payload: m.payload,
                    priority: m.priority,
                    profile_id: p.id.clone(),
                    profile_name: p.name.clone(),
                    profile_status: p.status,
                    firmware_contains: m.firmware_contains,
                    notes: m.notes,
                },
            ));
        }
    }
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.id.cmp(&b.3.id))
    });
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (_, _, _, choice) in rows {
        let key = (choice.id.clone(), choice.runtime.clone());
        if seen.insert(key) {
            out.push(choice);
        }
    }
    out
}

pub fn route_local_ip(target: &str) -> Option<String> {
    let bind = if target.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    let dest = if target.contains(':') {
        format!("[{target}]:9")
    } else {
        format!("{target}:9")
    };
    socket.connect(dest).ok()?;
    let addr = socket.local_addr().ok()?;
    Some(addr.ip().to_string())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

pub fn sdb_candidates(config: &AppConfig) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let configured = config.sdb_path.trim();
    if !configured.is_empty() {
        candidates.push(PathBuf::from(configured));
    }
    let exe = if cfg!(windows) { "sdb.exe" } else { "sdb" };
    if let Ok(value) = std::env::var("SDB") {
        if !value.trim().is_empty() {
            candidates.push(PathBuf::from(value.trim()));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("assets/bin").join(exe));
        candidates.push(cwd.join("bin").join(exe));
    }
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            candidates.push(dir.join(exe));
            candidates.push(dir.join("assets/bin").join(exe));
            candidates.push(dir.join("bin").join(exe));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("assets/bin").join(exe));
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join(exe));
        }
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [
            format!(".local/bin/{exe}"),
            format!(".local/share/yktvroot/{exe}"),
            format!("bin/{exe}"),
            format!("tizen-studio/tools/{exe}"),
            format!("TizenStudio/tools/{exe}"),
        ] {
            candidates.push(home.join(rel));
        }
        if cfg!(target_os = "macos") {
            candidates.push(PathBuf::from(
                "/Applications/TizenStudio.app/Contents/tools/sdb",
            ));
        }
    }
    for fixed in [
        "/opt/tizen-studio/tools/sdb",
        "/usr/local/tizen-studio/tools/sdb",
    ] {
        candidates.push(PathBuf::from(fixed));
    }
    let mut seen = std::collections::BTreeSet::new();
    candidates.retain(|p| seen.insert(p.to_string_lossy().to_string()));
    candidates
}

pub fn discover_sdb(config: &AppConfig) -> Option<PathBuf> {
    sdb_candidates(config)
        .into_iter()
        .find(|p| is_executable(p))
        .map(|p| p.canonicalize().unwrap_or(p))
}

pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let add_exe = cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe");
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        if add_exe {
            let exe_candidate = dir.join(format!("{name}.exe"));
            if is_executable(&exe_candidate) {
                return Some(exe_candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_payload_present() {
        assert_eq!(EMBEDDED_PAYLOAD.len(), 9216);
        assert!(EMBEDDED_PAYLOAD.starts_with(b"MZ"));
    }

    #[test]
    fn auto_profile_matches_owner_tv_and_falls_back() {
        let profiles = builtin_profiles();
        let config = AppConfig::default();
        let device = DeviceInfo {
            model_name: Some("UN50U8000FBXZA".into()),
            model: Some("25_X22U_UHD".into()),
            os: Some("Tizen".into()),
            ..Default::default()
        };
        let (p, reason) = resolve_profile(&config, &profiles, Some(&device));
        let p = p.unwrap();
        assert_eq!(p.id, DEFAULT_PROFILE_ID);
        assert!(reason.contains("Matched model"));
        assert_eq!(p.effective_methods()[0].id, "archive-root");
        let choices = build_method_choices(&config, &profiles, Some(&device));
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].id, "archive-root");
        assert_eq!(choices[0].runtime, "6.0");
        assert_eq!(choices[0].profile_status, ProfileStatus::Verified);

        let other = DeviceInfo {
            model_name: Some("UN65QN90FAFXZA".into()),
            model: Some("T-UNKNOWN".into()),
            os: Some("Tizen".into()),
            ..Default::default()
        };
        let (p, _) = resolve_profile(&config, &profiles, Some(&other));
        assert_eq!(p.unwrap().id, GENERIC_PROFILE_ID);
    }

    #[test]
    fn firmware_profiles_and_method_ordering_work() {
        let mut generic = DeviceProfile {
            id: "model-any".into(),
            name: "Model any".into(),
            status: ProfileStatus::Compatible,
            models: vec!["UN55TEST".into()],
            internal_models: vec![],
            firmware_contains: vec![],
            tizen_major: Some(9),
            methods: vec![crate::model::ProfileMethod {
                id: "archive-root".into(),
                runtime: "6.0".into(),
                payload: None,
                priority: 20,
                firmware_contains: vec![],
                notes: String::new(),
            }],
            backend: String::new(),
            runtime: String::new(),
            payload: None,
            telemetry_groups: None,
            notes: String::new(),
            source: None,
        };
        let mut specific = generic.clone();
        specific.id = "model-fw".into();
        specific.status = ProfileStatus::Verified;
        specific.firmware_contains = vec!["T-TEST-1234".into()];
        specific.methods = vec![crate::model::ProfileMethod {
            id: "archive-root".into(),
            runtime: "6.0".into(),
            payload: None,
            priority: 30,
            firmware_contains: vec![],
            notes: String::new(),
        }];
        generic.status = ProfileStatus::Experimental;
        let profiles = vec![specific, generic];
        let config = AppConfig::default();
        let device = DeviceInfo {
            model_name: Some("UN55TEST".into()),
            firmware_version: Some("T-TEST-1234.5".into()),
            os: Some("Tizen".into()),
            ..Default::default()
        };
        let (p, _) = resolve_profile(&config, &profiles, Some(&device));
        assert_eq!(p.unwrap().id, "model-fw");
        let choices = build_method_choices(&config, &profiles, Some(&device));
        assert_eq!(choices.len(), 1);
        assert_eq!(choices[0].profile_id, "model-fw");

        let unknown = DeviceInfo {
            model_name: Some("UN55TEST".into()),
            firmware_version: Some("Unknown".into()),
            os: Some("Tizen".into()),
            ..Default::default()
        };
        let choices = build_method_choices(&config, &profiles, Some(&unknown));
        assert_eq!(choices[0].profile_id, "model-fw");
    }

    #[test]
    fn selected_groups_default_and_roundtrip() {
        let c = AppConfig::default();
        assert_eq!(c.selected_groups(), default_group_ids());
        let toml_text = toml::to_string(&c).unwrap();
        let back: AppConfig = toml::from_str(&toml_text).unwrap();
        assert_eq!(back.selected_groups(), default_group_ids());
    }
}
