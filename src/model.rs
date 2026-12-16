use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub name: Option<String>,
    pub model_name: Option<String>,
    pub model: Option<String>,
    pub os: Option<String>,
    pub power_state: Option<String>,
    pub developer_mode: Option<String>,
    pub developer_ip: Option<String>,
    pub wifi_mac: Option<String>,
    pub duid: Option<String>,
    pub firmware_version: Option<String>,
    pub network_type: Option<String>,
    pub resolution: Option<String>,
}

fn string_field(obj: &Value, key: &str) -> Option<String> {
    obj.get(key).and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    })
}

impl DeviceInfo {
    pub fn from_api_json(value: &Value) -> Self {
        let device = value.get("device").unwrap_or(value);
        let pick = |key: &str| string_field(device, key).or_else(|| string_field(value, key));
        Self {
            name: pick("name"),
            model_name: pick("modelName"),
            model: pick("model"),
            os: pick("OS").or_else(|| pick("os")),
            power_state: pick("PowerState").or_else(|| pick("powerState")),
            developer_mode: pick("developerMode"),
            developer_ip: pick("developerIP"),
            wifi_mac: pick("wifiMac").or_else(|| pick("wifiMAC")),
            duid: pick("duid").or_else(|| pick("id")),
            firmware_version: pick("firmwareVersion"),
            network_type: pick("networkType"),
            resolution: pick("resolution"),
        }
    }

    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("Unknown TV")
    }

    pub fn display_model(&self) -> &str {
        self.model_name
            .as_deref()
            .or(self.model.as_deref())
            .unwrap_or("Unknown model")
    }

    pub fn is_tizen(&self) -> bool {
        self.os
            .as_deref()
            .map(|os| os.to_ascii_lowercase().contains("tizen"))
            .unwrap_or(false)
    }

    pub fn developer_mode_enabled(&self) -> bool {
        matches!(
            self.developer_mode.as_deref(),
            Some("1") | Some("true") | Some("on")
        )
    }

    pub fn is_on(&self) -> bool {
        matches!(
            self.power_state.as_deref(),
            Some("on") | Some("On") | Some("ON")
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileStatus {
    Verified,
    Compatible,
    #[default]
    Experimental,
}

impl ProfileStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Compatible => "COMPATIBLE",
            Self::Experimental => "EXPERIMENTAL",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileMethod {
    pub id: String,
    #[serde(default = "default_runtime")]
    pub runtime: String,
    #[serde(default)]
    pub payload: Option<String>,

    #[serde(default = "default_priority")]
    pub priority: u32,

    #[serde(default)]
    pub firmware_contains: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

fn default_runtime() -> String {
    "6.0".to_string()
}

fn default_priority() -> u32 {
    100
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: ProfileStatus,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub internal_models: Vec<String>,

    #[serde(default)]
    pub firmware_contains: Vec<String>,
    #[serde(default)]
    pub tizen_major: Option<u32>,

    #[serde(default)]
    pub methods: Vec<ProfileMethod>,

    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub payload: Option<String>,
    #[serde(default)]
    pub telemetry_groups: Option<Vec<String>>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MethodChoice {
    pub id: String,
    pub runtime: String,
    pub payload: Option<String>,
    pub priority: u32,
    pub profile_id: String,
    pub profile_name: String,
    pub profile_status: ProfileStatus,
    pub firmware_contains: Vec<String>,
    pub notes: String,
}

impl MethodChoice {
    pub fn to_method(&self) -> ProfileMethod {
        ProfileMethod {
            id: self.id.clone(),
            runtime: self.runtime.clone(),
            payload: self.payload.clone(),
            priority: self.priority,
            firmware_contains: self.firmware_contains.clone(),
            notes: self.notes.clone(),
        }
    }
}

impl DeviceProfile {
    pub fn matches_model(&self, device: &DeviceInfo) -> bool {
        let model_name = device.model_name.as_deref().unwrap_or_default();
        let internal = device.model.as_deref().unwrap_or_default();
        let model_match = self.models.iter().any(|m| {
            m == "*"
                || m.eq_ignore_ascii_case(model_name)
                || (!internal.is_empty() && m.eq_ignore_ascii_case(internal))
        });
        let internal_match = self
            .internal_models
            .iter()
            .any(|m| !internal.is_empty() && m.eq_ignore_ascii_case(internal));
        model_match || internal_match
    }

    pub fn matches(&self, device: &DeviceInfo) -> bool {
        self.matches_model(device) && firmware_allows(&self.firmware_contains, device)
    }

    pub fn effective_methods(&self) -> Vec<ProfileMethod> {
        if !self.methods.is_empty() {
            let mut methods = self.methods.clone();
            methods.sort_by_key(|m| m.priority);
            return methods;
        }
        let id = if self.backend.trim().is_empty() {
            "archive-root".to_string()
        } else {
            self.backend.trim().to_string()
        };
        vec![ProfileMethod {
            id,
            runtime: if self.runtime.trim().is_empty() {
                "6.0".to_string()
            } else {
                self.runtime.clone()
            },
            payload: self.payload.clone(),
            priority: 100,
            firmware_contains: vec![],
            notes: String::new(),
        }]
    }

    pub fn is_generic(&self) -> bool {
        self.id == "samsung-tizen-generic"
    }
}

pub fn firmware_is_known(device: &DeviceInfo) -> bool {
    device
        .firmware_version
        .as_deref()
        .map(|v| {
            let v = v.trim();
            !v.is_empty() && !v.eq_ignore_ascii_case("unknown") && v != "?"
        })
        .unwrap_or(false)
}

pub fn firmware_allows(constraints: &[String], device: &DeviceInfo) -> bool {
    if constraints.is_empty() {
        return true;
    }
    if !firmware_is_known(device) {
        return true;
    }
    let fw = device
        .firmware_version
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    constraints
        .iter()
        .any(|c| !c.trim().is_empty() && fw.contains(&c.trim().to_ascii_lowercase()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckItem {
    pub status: CheckStatus,
    pub title: String,
    pub detail: String,
}

impl CheckItem {
    pub fn pass(title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Pass,
            title: title.into(),
            detail: detail.into(),
        }
    }
    pub fn warn(title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Warn,
            title: title.into(),
            detail: detail.into(),
        }
    }
    pub fn fail(title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Fail,
            title: title.into(),
            detail: detail.into(),
        }
    }
    pub fn info(title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Info,
            title: title.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub open: bool,
    pub service: String,
    pub latency_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeReport {
    pub target: String,
    pub host_ip: String,
    pub probed_at: String,
    pub device_online: bool,
    pub device: Option<DeviceInfo>,
    pub device_error: Option<String>,
    pub raw_device_json: Option<Value>,
    pub ports: Vec<PortInfo>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub profile_status: Option<ProfileStatus>,
    pub profile_reason: String,
    pub methods: Vec<MethodChoice>,
    pub checks: Vec<CheckItem>,
    pub ready_to_exploit: bool,
    pub sdb_path: Option<String>,
    pub sdb_state: Option<String>,
    pub payload_source: String,
    pub payload_sha256: String,
}

impl ProbeReport {
    pub fn count(&self, status: CheckStatus) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }
    pub fn open_ports(&self) -> usize {
        self.ports.iter().filter(|p| p.open).count()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CleanupReport {
    pub staging_absent: bool,
    pub archive_absent: bool,
    pub signature_absent: bool,
    pub error: Option<String>,
}

impl CleanupReport {
    pub fn all_absent(&self) -> bool {
        self.error.is_none() && self.staging_absent && self.archive_absent && self.signature_absent
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootProof {
    pub target: String,
    pub package: String,
    #[serde(default)]
    pub method: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub launch_seconds: f64,
    pub uid_line: Option<String>,
    pub smack: Option<String>,
    pub authenticated_root: bool,
    pub marker_seen: bool,
    pub command_output: String,
    pub raw_output: String,
    pub cleanup: CleanupReport,
    pub log: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PackageInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub raw: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppRow {
    pub package: String,
    pub app_id: String,
    pub disabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UnitState {
    pub name: String,
    pub masked: bool,
    pub state: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TelemetryScan {
    pub target: String,
    pub scanned_at: String,
    pub packages: Vec<PackageInfo>,
    pub apps: Vec<AppRow>,
    pub disabled_count: usize,
    pub total_apps: usize,
    pub markers: BTreeMap<String, bool>,
    pub units: Vec<UnitState>,
    pub flags: BTreeMap<String, bool>,
    pub report_lines: Vec<String>,
}

impl TelemetryScan {
    pub fn package_ids(&self) -> Vec<&str> {
        self.packages.iter().map(|p| p.id.as_str()).collect()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TelemetryPlan {
    pub target: String,
    pub group_ids: Vec<String>,
    pub packages: Vec<String>,
    pub apps: Vec<String>,
    pub markers: Vec<String>,
    pub masks: Vec<String>,
    pub flags: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TelemetryApplyResult {
    pub target: String,
    pub dry_run: bool,
    pub packages_matched: usize,
    pub apps_matched: usize,
    pub apps_disabled: usize,
    pub apps_already_disabled: usize,
    pub apps_failed: usize,
    pub markers_created: usize,
    pub markers_existing: usize,
    pub units_masked: usize,
    pub units_stopped: usize,
    pub unit_stop_failures: usize,
    pub flags_removed: usize,
    pub db_disabled_rows_after: Option<usize>,
    pub undo_log_tv_path: Option<String>,
    pub undo_local_path: Option<String>,
    pub undo_content: Option<String>,
    pub report_tv_path: Option<String>,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
    pub summary_lines: Vec<String>,
}
