use crate::config::config_dir;
use crate::http::{http_get, http_request};
use crate::model::DeviceInfo;
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const API_PORT: u16 = 8001;
pub const DIAL_PORT: u16 = 8080;
pub const APP_CATEGORIES: [&str; 3] = ["Video", "Music", "Live"];
pub const ACTIVITY_CAP: usize = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppProtocol {
    Rest,
    Dial,
}

#[derive(Clone, Copy, Debug)]
pub struct AppPreset {
    pub key: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub protocol: AppProtocol,
    pub target: &'static str,
}

pub const PRESETS: &[AppPreset] = &[
    AppPreset {
        key: "youtube",
        title: "YouTube",
        category: "Video",
        protocol: AppProtocol::Rest,
        target: "111299001912",
    },
    AppPreset {
        key: "netflix",
        title: "Netflix",
        category: "Video",
        protocol: AppProtocol::Dial,
        target: "Netflix",
    },
    AppPreset {
        key: "prime",
        title: "Prime Video",
        category: "Video",
        protocol: AppProtocol::Rest,
        target: "3201910019365",
    },
    AppPreset {
        key: "disney",
        title: "Disney+",
        category: "Video",
        protocol: AppProtocol::Rest,
        target: "3201901017640",
    },
    AppPreset {
        key: "hulu",
        title: "Hulu",
        category: "Video",
        protocol: AppProtocol::Dial,
        target: "Hulu",
    },
    AppPreset {
        key: "appletv",
        title: "Apple TV",
        category: "Video",
        protocol: AppProtocol::Rest,
        target: "3201807016597",
    },
    AppPreset {
        key: "spotify",
        title: "Spotify",
        category: "Music",
        protocol: AppProtocol::Rest,
        target: "3201606009684",
    },
    AppPreset {
        key: "twitch",
        title: "Twitch",
        category: "Live",
        protocol: AppProtocol::Dial,
        target: "Twitch",
    },
];

pub fn preset(key: &str) -> Option<&'static AppPreset> {
    PRESETS.iter().find(|p| p.key == key)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppRuntime {
    pub available: bool,
    pub running: bool,
    pub visible: bool,
    pub version: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeviceSnapshot {
    pub ip: String,

    pub fetched_at: u64,

    pub last_success: Option<u64>,
    pub info: Option<DeviceInfo>,
    pub apps: BTreeMap<String, AppRuntime>,
    pub error: Option<String>,
}

impl DeviceSnapshot {
    pub fn online(&self) -> bool {
        self.info.is_some() && self.error.is_none()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SavedDevice {
    pub ip: String,
    pub name: String,
    pub model_name: String,
    pub added_at: u64,
    pub last_seen: Option<u64>,
}

impl SavedDevice {
    pub fn title(&self) -> String {
        if self.name.is_empty() {
            self.ip.clone()
        } else {
            self.name.clone()
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub at: u64,
    pub device: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagerStore {
    pub devices: Vec<SavedDevice>,
    pub active_ip: Option<String>,
    pub snapshots: BTreeMap<String, DeviceSnapshot>,
    pub activity: Vec<ActivityEntry>,

    pub auto_refresh_secs: u64,
    pub timeout_ms: u64,
    pub scan_range: String,
    pub compact_rows: bool,
    pub auto_scan_on_start: bool,
}

impl Default for ManagerStore {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            active_ip: None,
            snapshots: BTreeMap::new(),
            activity: Vec::new(),
            auto_refresh_secs: 30,
            timeout_ms: 1500,
            scan_range: String::new(),
            compact_rows: false,
            auto_scan_on_start: true,
        }
    }
}

impl ManagerStore {
    pub fn ensure_active(&mut self) -> Option<String> {
        if let Some(ip) = &self.active_ip {
            if self.devices.iter().any(|d| &d.ip == ip) {
                return Some(ip.clone());
            }
        }
        self.active_ip = self.devices.first().map(|d| d.ip.clone());
        self.active_ip.clone()
    }

    pub fn active_device(&self) -> Option<&SavedDevice> {
        let ip = self.active_ip.as_deref()?;
        self.devices.iter().find(|d| d.ip == ip)
    }

    pub fn active_snapshot(&self) -> Option<&DeviceSnapshot> {
        let ip = self.active_ip.as_deref()?;
        self.snapshots.get(ip)
    }

    pub fn active_is_online(&self) -> bool {
        self.active_snapshot().map(|s| s.online()).unwrap_or(false)
    }

    pub fn upsert_device(&mut self, ip: &str, info: Option<&DeviceInfo>, now: u64) -> bool {
        let existing = self.devices.iter_mut().find(|d| d.ip == ip);
        let new = existing.is_none();
        let entry = match existing {
            Some(entry) => entry,
            None => {
                self.devices.push(SavedDevice {
                    ip: ip.to_string(),
                    name: String::new(),
                    model_name: String::new(),
                    added_at: now,
                    last_seen: None,
                });
                self.devices.last_mut().expect("just pushed")
            }
        };
        if let Some(info) = info {
            if !info.display_name().is_empty() && info.display_name() != "Unknown TV" {
                entry.name = info.display_name().to_string();
            }
            if !info.display_model().is_empty() && info.display_model() != "Unknown model" {
                entry.model_name = info.display_model().to_string();
            }
            entry.last_seen = Some(now);
        } else if entry.name.is_empty() {
            entry.name = format!("TV {ip}");
        }
        if self.active_ip.is_none() {
            self.active_ip = Some(ip.to_string());
        }
        self.sort_devices();
        new
    }

    fn sort_devices(&mut self) {
        let active = self.active_ip.clone();
        self.devices.sort_by(|a, b| {
            let a_active = active.as_deref() == Some(a.ip.as_str());
            let b_active = active.as_deref() == Some(b.ip.as_str());
            b_active
                .cmp(&a_active)
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| ip_key(&a.ip).cmp(&ip_key(&b.ip)))
        });
    }

    pub fn select_device(&mut self, ip: &str) -> bool {
        if self.devices.iter().any(|d| d.ip == ip) {
            self.active_ip = Some(ip.to_string());
            self.sort_devices();
            true
        } else {
            false
        }
    }

    pub fn remove_device(&mut self, ip: &str) {
        self.devices.retain(|d| d.ip != ip);
        self.snapshots.remove(ip);
        if self.active_ip.as_deref() == Some(ip) {
            self.active_ip = self.devices.first().map(|d| d.ip.clone());
        }
    }

    pub fn apply_snapshot_success(
        &mut self,
        ip: &str,
        info: DeviceInfo,
        apps: BTreeMap<String, AppRuntime>,
        now: u64,
    ) {
        self.upsert_device(ip, Some(&info), now);
        self.snapshots.insert(
            ip.to_string(),
            DeviceSnapshot {
                ip: ip.to_string(),
                fetched_at: now,
                last_success: Some(now),
                info: Some(info),
                apps,
                error: None,
            },
        );
    }

    pub fn apply_snapshot_error(&mut self, ip: &str, error: String, now: u64) {
        let snap = self
            .snapshots
            .entry(ip.to_string())
            .or_insert_with(|| DeviceSnapshot {
                ip: ip.to_string(),
                ..Default::default()
            });
        snap.fetched_at = now;
        snap.error = Some(error);
    }

    pub fn push_activity(&mut self, device: impl Into<String>, text: impl Into<String>, now: u64) {
        self.activity.push(ActivityEntry {
            at: now,
            device: device.into(),
            text: text.into(),
        });
        if self.activity.len() > ACTIVITY_CAP {
            let drop = self.activity.len() - ACTIVITY_CAP;
            self.activity.drain(0..drop);
        }
    }

    pub fn clear_cache(&mut self) {
        self.snapshots.clear();
        for d in &mut self.devices {
            d.last_seen = None;
        }
    }
}

fn ip_key(ip: &str) -> u32 {
    ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_age(now: u64, then: u64) -> String {
    let secs = now.saturating_sub(then);
    match secs {
        0..=4 => "just now".to_string(),
        5..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

pub fn format_clock(unix: u64) -> String {
    Local
        .timestamp_opt(unix as i64, 0)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".to_string())
}

pub fn store_path() -> PathBuf {
    config_dir().join("manager.json")
}

pub fn load_store() -> ManagerStore {
    load_store_from(&store_path()).unwrap_or_else(|e| {
        eprintln!(
            "warning: could not load {}: {e}; starting fresh",
            store_path().display()
        );
        ManagerStore::default()
    })
}

pub fn load_store_from(path: &Path) -> Result<ManagerStore, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut store: ManagerStore = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    store.ensure_active();
    if store.activity.len() > ACTIVITY_CAP {
        let drop = store.activity.len() - ACTIVITY_CAP;
        store.activity.drain(0..drop);
    }
    store.timeout_ms = store.timeout_ms.clamp(300, 10_000);
    Ok(store)
}

pub fn save_store_to(path: &Path, store: &ManagerStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let data = serde_json::to_vec(store).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, data).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(first) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)
            .map_err(|e| format!("replace {}: {e} (initial rename: {first})", path.display()))?;
    }
    Ok(())
}

pub fn validate_manual_ip(text: &str) -> Result<String, String> {
    let ip: Ipv4Addr = text
        .trim()
        .parse()
        .map_err(|_| "Enter a valid IPv4 address, for example 192.168.1.50".to_string())?;
    let octets = ip.octets();
    let cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    if ip.is_private() || ip.is_link_local() || cgnat {
        Ok(ip.to_string())
    } else {
        Err(
            "Only private/local or Tailscale (100.64.0.0/10) IPv4 addresses are allowed"
                .to_string(),
        )
    }
}

pub fn parse_dial_state(body: &str) -> AppRuntime {
    let state = xml_tag(body, "state");
    let version = xml_tag(body, "version");
    AppRuntime {
        available: true,
        running: state
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("running"))
            .unwrap_or(false),
        visible: false,
        version,
        error: None,
    }
}

fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let rest = &body[start..];
    let end = rest.find(&close)?;
    let value = rest[..end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn parse_rest_app(body: &str) -> Result<AppRuntime, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|_| "app status returned invalid JSON".to_string())?;
    if value.get("code").and_then(|v| v.as_u64()) == Some(404) {
        return Ok(AppRuntime::default());
    }
    let available = value.is_object();
    Ok(AppRuntime {
        available,
        running: value
            .get("running")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        visible: value
            .get("visible")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        version: value
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        error: None,
    })
}

pub fn fetch_device_info(ip: &str, timeout_ms: u64) -> Result<DeviceInfo, String> {
    let resp = http_get(ip, API_PORT, "/api/v2/", timeout_ms)?;
    if resp.status != 200 {
        return Err(format!("device API returned HTTP {}", resp.status));
    }
    let value: serde_json::Value = serde_json::from_str(&resp.body)
        .map_err(|_| "device API returned invalid JSON".to_string())?;
    let info = DeviceInfo::from_api_json(&value);
    if info.model_name.is_none() && info.name.is_none() && info.model.is_none() {
        return Err("device API response did not contain Samsung TV fields".to_string());
    }
    Ok(info)
}

pub fn fetch_app_state(ip: &str, preset: &AppPreset, timeout_ms: u64) -> AppRuntime {
    match preset.protocol {
        AppProtocol::Rest => {
            let path = format!("/api/v2/applications/{}", preset.target);
            match http_get(ip, API_PORT, &path, timeout_ms) {
                Ok(resp) if resp.status == 200 => {
                    parse_rest_app(&resp.body).unwrap_or(AppRuntime {
                        error: Some("app status parse error".to_string()),
                        ..Default::default()
                    })
                }
                Ok(resp) if resp.status == 404 => AppRuntime::default(),
                Ok(resp) => AppRuntime {
                    error: Some(format!("HTTP {}", resp.status)),
                    ..Default::default()
                },
                Err(e) => AppRuntime {
                    error: Some(e),
                    ..Default::default()
                },
            }
        }
        AppProtocol::Dial => {
            let path = format!("/ws/apps/{}", preset.target);
            match http_get(ip, DIAL_PORT, &path, timeout_ms) {
                Ok(resp) if resp.status == 200 => parse_dial_state(&resp.body),
                Ok(resp) if resp.status == 404 => AppRuntime::default(),
                Ok(resp) => AppRuntime {
                    error: Some(format!("HTTP {}", resp.status)),
                    ..Default::default()
                },
                Err(e) => AppRuntime {
                    error: Some(e),
                    ..Default::default()
                },
            }
        }
    }
}

pub fn fetch_snapshot(
    ip: &str,
    timeout_ms: u64,
) -> Result<(DeviceInfo, BTreeMap<String, AppRuntime>), String> {
    let info = fetch_device_info(ip, timeout_ms)?;
    let mut apps = BTreeMap::new();
    for preset in PRESETS {
        apps.insert(
            preset.key.to_string(),
            fetch_app_state(ip, preset, timeout_ms),
        );
    }
    Ok((info, apps))
}

pub fn app_action(
    ip: &str,
    preset: &AppPreset,
    close: bool,
    timeout_ms: u64,
) -> Result<(), String> {
    match (preset.protocol, close) {
        (AppProtocol::Rest, false) => {
            let path = format!("/api/v2/applications/{}", preset.target);
            let resp = http_request(ip, API_PORT, "POST", &path, Some(&[]), timeout_ms)?;
            if resp.status != 200 {
                return Err(format!("launch failed (HTTP {})", resp.status));
            }
            let body = resp.body.trim();
            let ok = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| body.eq_ignore_ascii_case("true"));
            if !ok {
                return Err(format!("TV refused launch: {}", truncate(body, 100)));
            }
            Ok(())
        }
        (AppProtocol::Rest, true) => {
            let path = format!("/api/v2/applications/{}", preset.target);
            let resp = http_request(ip, API_PORT, "DELETE", &path, Some(&[]), timeout_ms)?;
            if resp.status == 200 || resp.status == 204 {
                Ok(())
            } else {
                Err(format!("close failed (HTTP {})", resp.status))
            }
        }
        (AppProtocol::Dial, false) => {
            let path = format!("/ws/apps/{}", preset.target);
            let resp = http_request(ip, DIAL_PORT, "POST", &path, Some(&[]), timeout_ms)?;
            if resp.status == 200 || resp.status == 201 {
                Ok(())
            } else {
                Err(format!("DIAL launch failed (HTTP {})", resp.status))
            }
        }
        (AppProtocol::Dial, true) => {
            let mut last = String::new();
            for path in [
                format!("/ws/apps/{}/run", preset.target),
                format!("/ws/apps/{}", preset.target),
            ] {
                let resp = http_request(ip, DIAL_PORT, "DELETE", &path, Some(&[]), timeout_ms)?;
                if resp.status == 200 || resp.status == 204 {
                    return Ok(());
                }
                if resp.status != 404 {
                    return Err(format!("DIAL close failed (HTTP {})", resp.status));
                }
                last = format!("HTTP {}", resp.status);
            }
            Err(format!(
                "DIAL close failed: no stop endpoint accepted ({last})"
            ))
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn manual_ip_validation_allows_local_only() {
        assert_eq!(
            validate_manual_ip(" 192.168.1.50 ").unwrap(),
            "192.168.1.50"
        );
        assert!(validate_manual_ip("10.0.0.5").is_ok());
        assert!(validate_manual_ip("100.93.1.2").is_ok());
        assert!(validate_manual_ip("8.8.8.8").is_err());
        assert!(validate_manual_ip("example.com").is_err());
    }

    #[test]
    fn parses_dial_and_rest_status() {
        let dial = parse_dial_state(
            "<service><name>Netflix</name><state>running</state><version>80.24</version></service>",
        );
        assert!(dial.available && dial.running);
        assert_eq!(dial.version.as_deref(), Some("80.24"));
        let rest = parse_rest_app(
            r#"{"id":"111299001912","name":"YouTube","running":true,"visible":true,"version":"2.1.527"}"#,
        )
        .unwrap();
        assert!(rest.available && rest.running && rest.visible);
        assert_eq!(rest.version.as_deref(), Some("2.1.527"));
        let missing = parse_rest_app(r#"{"code":404,"message":"Not found"}"#).unwrap();
        assert!(!missing.available);
    }

    #[test]
    fn failure_keeps_cached_snapshot() {
        let mut store = ManagerStore::default();
        let info = DeviceInfo {
            name: Some("Test TV".into()),
            model_name: Some("UN50UFBXZA".into()),
            power_state: Some("on".into()),
            os: Some("Tizen".into()),
            ..Default::default()
        };
        store.apply_snapshot_success("192.168.1.50", info, BTreeMap::new(), 100);
        assert!(store.active_is_online() || store.active_ip.is_none());
        store.active_ip = Some("192.168.1.50".into());
        assert!(store.active_is_online());
        store.apply_snapshot_error("192.168.1.50", "timeout".into(), 160);
        let snap = store.active_snapshot().unwrap();
        assert!(!snap.online());
        assert_eq!(snap.error.as_deref(), Some("timeout"));
        assert_eq!(snap.info.as_ref().unwrap().display_name(), "Test TV");
        assert_eq!(snap.last_success, Some(100));
        assert_eq!(snap.fetched_at, 160);
    }

    #[test]
    fn store_roundtrip_and_active_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("manager.json");
        let mut store = ManagerStore::default();
        store.upsert_device("192.168.1.50", None, 10);
        store.upsert_device("192.168.1.60", None, 11);
        assert_eq!(store.active_ip.as_deref(), Some("192.168.1.50"));
        assert!(store.select_device("192.168.1.60"));
        store.push_activity("TV", "Refreshed", 12);
        save_store_to(&path, &store).unwrap();
        let back = load_store_from(&path).unwrap();
        assert_eq!(back.devices.len(), 2);
        assert_eq!(back.active_ip.as_deref(), Some("192.168.1.60"));
        assert_eq!(back.activity.len(), 1);
        assert_eq!(back.auto_refresh_secs, 30);
    }

    #[test]
    fn removing_active_picks_next_device() {
        let mut store = ManagerStore::default();
        store.upsert_device("192.168.1.50", None, 1);
        store.upsert_device("192.168.1.60", None, 2);
        store.select_device("192.168.1.50");
        store.remove_device("192.168.1.50");
        assert_eq!(store.devices.len(), 1);
        assert_eq!(store.active_ip.as_deref(), Some("192.168.1.60"));
        store.remove_device("192.168.1.60");
        assert!(store.active_ip.is_none());
    }
}
