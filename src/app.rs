use crate::archive_root::{default_method, RootRequest};
use crate::art::{self, *};
use crate::config::{
    config_path, data_dir, discover_sdb, external_profiles_dir, load_profiles, resolve_profile,
    save_config, AppConfig,
};
use crate::discover::{discover_tvs, DiscoveredTv, DiscoveryReport};
use crate::home::{
    self, AppLaunchResult, HomeSetResult, HomeState, PackageRemovalReport, RemovalStatus, WgtInfo,
    WgtInstallResult, STOCK_HOME_APP, YKTV_HOME_APP,
};
use crate::manager::{
    self, format_age, format_clock, now_unix, DeviceSnapshot, ManagerStore, APP_CATEGORIES, PRESETS,
};
use crate::model::{
    CheckStatus, DeviceInfo, DeviceProfile, ProbeReport, ProfileStatus, RootProof,
    TelemetryApplyResult, TelemetryScan,
};
use crate::remote::{self, KeyResult};
use crate::requirements::{detect_system, RequirementCheck, SystemReport};
use crate::telemetry::{
    all_group_ids, all_groups, default_group_ids, group_match_count, plan_for_scan, GroupKind,
};
use crate::{
    latest_undo, perform_apply, perform_home_scan, perform_install_wgt, perform_launch_app,
    perform_probe, perform_root_exec, perform_scan, perform_set_home, perform_undo,
};
use eframe::egui::{self, *};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Devices,
    Apps,
    Remote,
    Probe,
    Root,
    HomeApps,
    Telemetry,
    Shell,
    Activity,
    Profiles,
    Settings,
}

impl Page {
    const SECTIONS: [(&'static str, &'static [Page]); 3] = [
        (
            "MANAGE",
            &[Page::Overview, Page::Devices, Page::Apps, Page::Remote],
        ),
        (
            "TV TOOLS",
            &[
                Page::Probe,
                Page::Root,
                Page::HomeApps,
                Page::Telemetry,
                Page::Shell,
            ],
        ),
        ("SYSTEM", &[Page::Activity, Page::Profiles, Page::Settings]),
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Devices => "Devices",
            Self::Apps => "Apps",
            Self::Remote => "Remote",
            Self::Probe => "Probe",
            Self::Root => "Root",
            Self::HomeApps => "Software",
            Self::Telemetry => "Tracking",
            Self::Shell => "Shell",
            Self::Activity => "Activity",
            Self::Profiles => "Profiles",
            Self::Settings => "Settings",
        }
    }

    fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "overview" => Some(Self::Overview),
            "devices" | "device" | "discover" => Some(Self::Devices),
            "apps" | "applications" => Some(Self::Apps),
            "remote" | "control" => Some(Self::Remote),
            "probe" => Some(Self::Probe),
            "root" | "exploit" => Some(Self::Root),
            "home" | "home-apps" | "homeapps" | "launcher" | "software" => Some(Self::HomeApps),
            "telemetry" | "cleanup" | "tracking" => Some(Self::Telemetry),
            "shell" | "root-shell" => Some(Self::Shell),
            "activity" | "log" | "logs" => Some(Self::Activity),
            "profiles" => Some(Self::Profiles),
            "settings" | "setup" | "tools" => Some(Self::Settings),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskKind {
    Probe,
    Exploit,
    TelemetryScan,
    TelemetryApply,
    TelemetryUndo,
    HomeScan,
    HomeSign,
    HomeInstall,
    HomeRemove,
    RemoteKey,
    RemoteWake,
    HomeProvision,
    HomeSet,
    HomeLaunch,
    Shell,
}

struct TaskInfo;

enum RefreshState {
    Running,
    Discard,
    Queued { manual: bool },
}

struct Toast {
    text: String,
    error: bool,
    until: Instant,
}

struct ShellLine {
    kind: ShellLineKind,
    text: String,
}

enum ShellLineKind {
    Command,
    Output,
    Error,
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum HomeModal {
    None,
    Install(WgtInfo),
    Remove(Vec<String>),
    SetHome { target: String, startup: bool },
}

enum BgMsg {
    Log(String),
    Probe(Result<ProbeReport, String>),
    Exploit(Result<RootProof, String>),
    TelemetryScan(Result<(TelemetryScan, RootProof), String>),
    TelemetryApply {
        dry_run: bool,
        result: Result<(TelemetryApplyResult, RootProof), String>,
    },
    TelemetryUndo {
        label: String,
        result: Result<(TelemetryApplyResult, RootProof), String>,
    },
    HomeScan(Result<(HomeState, RootProof), String>),
    HomeSign(Result<(WgtInfo, PathBuf), String>),
    HomeProvision(Result<String, String>),
    HomeInstall(Result<(WgtInstallResult, RootProof), String>),
    HomeRemove(Result<(PackageRemovalReport, RootProof), String>),
    RemoteKey(Result<(KeyResult, RootProof), String>),
    RemoteWake(Result<(), String>),
    HomeSet {
        target_app: String,
        startup: bool,
        result: Result<(HomeSetResult, RootProof), String>,
    },
    HomeLaunch {
        app_id: String,
        result: Result<(AppLaunchResult, RootProof), String>,
    },
    Shell {
        command: String,
        result: Result<RootProof, String>,
    },
    Discover(Result<DiscoveryReport, String>),
    Refresh {
        ip: String,
        manual: bool,
        result: Result<(DeviceInfo, BTreeMap<String, manager::AppRuntime>), String>,
    },
    AddDevice {
        ip: String,
        result: Result<DeviceInfo, String>,
    },
    AppAction {
        ip: String,
        preset_key: String,
        close: bool,
        result: Result<(), String>,
    },
}

enum UiAction {
    SetPage(Page),
    SelectDevice(String),
    RemoveDevice(String),
    ScanNetwork {
        range: String,
    },
    AddManualIp(String),
    RefreshActive,
    AppAction {
        key: String,
        close: bool,
    },
    UpdateManagerSettings {
        auto_refresh_secs: u64,
        timeout_ms: u64,
        compact_rows: bool,
        auto_scan_on_start: bool,
    },
    ApplyScanRange(String),
    ClearCache,
    ClearTaskLog,
    Probe,
    Exploit,
    TelemetryScan,
    TelemetryDryRun,
    TelemetryApply,
    TelemetryUndo {
        path: PathBuf,
        content: String,
    },
    HomeScan,
    InspectWgt(String),
    SignWgt,
    ProvisionCerts,
    InstallWgt,
    RemovePackages {
        ids: Vec<String>,
        dry_run: bool,
    },
    RemoteKey(String),
    RemoteWake,
    HomeSet {
        target: String,
        startup: bool,
    },
    HomeLaunch {
        app_id: String,
    },
    ShellRun(String),
    ReloadProfiles,
    RefreshSetup,
    DetectSdb,
    DetectSigner,
    UpdateDraft(Box<AppConfig>),
    SaveSettings,
    ForgetTarget,
}

struct TaskLogLine {
    text: String,
    size: Vec2,
}

#[derive(Default)]
struct TaskLog {
    lines: VecDeque<TaskLogLine>,
    layout: (f32, f32),
}

impl TaskLog {
    fn push(&mut self, text: String) {
        self.lines.push_front(TaskLogLine {
            text,
            size: Vec2::ZERO,
        });
        self.lines.truncate(240);
    }

    fn show(&mut self, ui: &mut Ui) {
        let layout = (ui.available_width(), ui.ctx().pixels_per_point());
        let reuse = self.layout == layout;
        self.layout = layout;
        for line in &mut self.lines {
            if reuse
                && line.size.y > 0.
                && !ui.is_rect_visible(Rect::from_min_size(ui.next_widget_position(), line.size))
            {
                ui.allocate_space(line.size);
            } else {
                line.size = ui
                    .label(RichText::new(&line.text).size(12.5).color(SOFT))
                    .rect
                    .size();
            }
        }
    }
}

struct ViewState {
    page: Page,
    manual_ip: String,
    scan_range_input: String,
    toast: Option<Toast>,
    app_search: String,
    app_category: Option<usize>,
    app_rows: Vec<usize>,
    app_filter_query: String,
    app_filter_cat: Option<usize>,
    app_filter_valid: bool,
    selected_groups: BTreeSet<String>,
    confirm_apply: bool,
    undo_pending: Option<(PathBuf, String)>,
    latest_undo: Option<(PathBuf, String)>,
    wgt_path_input: String,
    wgt_info: Option<WgtInfo>,
    wgt_error: Option<String>,
    home_modal: HomeModal,
    home_target_input: String,
    set_startup: bool,
    home_app_filter: String,
    home_app_rows: Vec<usize>,
    home_app_filter_query: String,
    home_app_filter_scan: String,
    home_app_filter_valid: bool,
    home_previous_op: Option<String>,
    selected_packages: BTreeSet<String>,
    package_filter: String,
    shell_input: String,
    shell_lines: Vec<ShellLine>,
    shell_history: Vec<String>,
    shell_history_idx: Option<usize>,
    task_log: TaskLog,
    profiles_msg: Option<String>,
    settings_msg: Option<String>,
    setup_msg: Option<String>,
}

impl ViewState {
    fn new(config: &AppConfig, store: &ManagerStore, page: Page) -> Self {
        Self {
            page,
            manual_ip: store.active_ip.clone().unwrap_or_default(),
            scan_range_input: store.settings_or_default().scan_range.clone(),
            toast: None,
            app_search: String::new(),
            app_category: None,
            app_rows: Vec::new(),
            app_filter_query: String::new(),
            app_filter_cat: None,
            app_filter_valid: false,
            selected_groups: config.selected_groups().into_iter().collect(),
            confirm_apply: false,
            undo_pending: None,
            latest_undo: latest_undo(),
            wgt_path_input: String::new(),
            wgt_info: None,
            wgt_error: None,
            home_modal: HomeModal::None,
            home_target_input: String::new(),
            set_startup: true,
            home_app_filter: String::new(),
            home_app_rows: Vec::new(),
            home_app_filter_query: String::new(),
            home_app_filter_scan: String::new(),
            home_app_filter_valid: false,
            home_previous_op: None,
            selected_packages: BTreeSet::new(),
            package_filter: String::new(),
            shell_input: String::new(),
            shell_lines: Vec::new(),
            shell_history: Vec::new(),
            shell_history_idx: None,
            task_log: TaskLog::default(),
            profiles_msg: None,
            settings_msg: None,
            setup_msg: None,
        }
    }
}

trait ManagerSettingsExt {
    fn settings_or_default(&self) -> ManagerSettings;
}
#[derive(Clone, PartialEq, Eq)]
struct ManagerSettings {
    auto_refresh_secs: u64,
    timeout_ms: u64,
    scan_range: String,
    compact_rows: bool,
    auto_scan_on_start: bool,
}
impl ManagerSettingsExt for ManagerStore {
    fn settings_or_default(&self) -> ManagerSettings {
        ManagerSettings {
            auto_refresh_secs: self.auto_refresh_secs,
            timeout_ms: self.timeout_ms,
            scan_range: self.scan_range.clone(),
            compact_rows: self.compact_rows,
            auto_scan_on_start: self.auto_scan_on_start,
        }
    }
}

pub struct YktvRootApp {
    config: AppConfig,
    draft: AppConfig,
    profiles: Vec<DeviceProfile>,
    setup: SystemReport,
    store: ManagerStore,
    store_dirty: bool,
    view: ViewState,
    tx: Sender<BgMsg>,
    rx: Receiver<BgMsg>,
    task: Option<TaskInfo>,
    scan_running: bool,
    add_running: bool,
    refreshing: Option<RefreshState>,
    action_running: Option<(String, String)>,
    auto_scan_attempted: bool,
    probe: Option<ProbeReport>,
    probe_error: Option<String>,
    root_proof: Option<RootProof>,
    root_error: Option<String>,
    scan: Option<TelemetryScan>,
    scan_error: Option<String>,
    telemetry_result: Option<TelemetryApplyResult>,
    telemetry_error: Option<String>,
    home_state: Option<HomeState>,
    home_error: Option<String>,
    install_result: Option<WgtInstallResult>,
    install_error: Option<String>,
    home_set_result: Option<HomeSetResult>,
    home_action_error: Option<String>,
    launch_result: Option<AppLaunchResult>,
    removal_report: Option<PackageRemovalReport>,
    removal_error: Option<String>,
    remote_result: Option<KeyResult>,
    remote_error: Option<String>,
}

impl YktvRootApp {
    fn new(cc: &eframe::CreationContext<'_>, mut config: AppConfig, start_page: Page) -> Self {
        art::style(&cc.egui_ctx);
        let profiles = load_profiles();
        let mut store = manager::load_store();
        let original_host = config.host.trim().to_string();
        if store.active_ip.is_none() && !original_host.is_empty() {
            let now = now_unix();
            store.upsert_device(&original_host, None, now);
            store.select_device(&original_host);
        } else if let Some(ip) = store.ensure_active() {
            if original_host.is_empty() {
                config.host = ip;
            }
        }
        if config.host != original_host {
            let _ = save_config(&config);
        }
        let setup = detect_system(&config);
        let (tx, rx) = mpsc::channel();
        let view = ViewState::new(&config, &store, start_page);
        Self {
            draft: config.clone(),
            config,
            profiles,
            setup,
            store,
            store_dirty: false,
            view,
            tx,
            rx,
            task: None,
            scan_running: false,
            add_running: false,
            refreshing: None,
            action_running: None,
            auto_scan_attempted: false,
            probe: None,
            probe_error: None,
            root_proof: None,
            root_error: None,
            scan: None,
            scan_error: None,
            telemetry_result: None,
            telemetry_error: None,
            home_state: None,
            home_error: None,
            install_result: None,
            install_error: None,
            home_set_result: None,
            home_action_error: None,
            launch_result: None,
            removal_report: None,
            removal_error: None,
            remote_result: None,
            remote_error: None,
        }
    }

    #[cfg(test)]
    fn for_test(config: AppConfig, store: ManagerStore, page: Page) -> Self {
        let profiles = load_profiles();
        let setup = detect_system(&config);
        let (tx, rx) = mpsc::channel();
        let view = ViewState::new(&config, &store, page);
        Self {
            draft: config.clone(),
            config,
            profiles,
            setup,
            store,
            store_dirty: false,
            view,
            tx,
            rx,
            task: None,
            scan_running: false,
            add_running: false,
            refreshing: None,
            action_running: None,
            auto_scan_attempted: true,
            probe: None,
            probe_error: None,
            root_proof: None,
            root_error: None,
            scan: None,
            scan_error: None,
            telemetry_result: None,
            telemetry_error: None,
            home_state: None,
            home_error: None,
            install_result: None,
            install_error: None,
            home_set_result: None,
            home_action_error: None,
            launch_result: None,
            removal_report: None,
            removal_error: None,
            remote_result: None,
            remote_error: None,
        }
    }

    fn busy(&self) -> bool {
        self.task.is_some()
    }

    fn probe_for_target(&self) -> Option<&ProbeReport> {
        self.probe
            .as_ref()
            .filter(|probe| probe.target == self.config.host.trim())
    }

    fn root_proof_for_target(&self) -> Option<&RootProof> {
        self.root_proof
            .as_ref()
            .filter(|proof| proof.target == self.config.host)
    }

    fn root_verified(&self) -> bool {
        self.root_proof_for_target()
            .is_some_and(|proof| proof.authenticated_root)
    }

    fn any_network_task(&self) -> bool {
        self.scan_running
            || self.add_running
            || self.refreshing.is_some()
            || self.action_running.is_some()
    }

    fn active_name(&self) -> String {
        self.store
            .active_device()
            .map(|d| d.title())
            .unwrap_or_else(|| "System".to_string())
    }

    fn device_label(&self, ip: &str) -> String {
        self.store
            .devices
            .iter()
            .find(|d| d.ip == ip)
            .map(|d| d.title())
            .unwrap_or_else(|| ip.to_string())
    }

    fn toast(&mut self, text: impl Into<String>, error: bool) {
        self.view.toast = Some(Toast {
            text: text.into(),
            error,
            until: Instant::now() + Duration::from_secs(4),
        });
    }

    fn add_activity(&mut self, device: &str, text: impl Into<String>) {
        self.store.push_activity(device, text, now_unix());
        self.store_dirty = true;
    }

    fn runtime(&self) -> String {
        self.probe
            .as_ref()
            .and_then(|p| p.methods.first())
            .map(|m| m.runtime.clone())
            .or_else(|| {
                self.probe
                    .as_ref()
                    .and_then(|p| p.profile_id.as_ref())
                    .and_then(|id| self.profiles.iter().find(|p| &p.id == id))
                    .and_then(|p| p.effective_methods().first().map(|m| m.runtime.clone()))
            })
            .unwrap_or_else(|| "6.0".to_string())
    }

    fn active_profile(&self) -> Option<&DeviceProfile> {
        if let Some(p) = &self.probe {
            if let Some(id) = &p.profile_id {
                if let Some(found) = self.profiles.iter().find(|x| &x.id == id) {
                    return Some(found);
                }
            }
        }
        resolve_profile(&self.config, &self.profiles, None).0
    }

    fn root_request(&self) -> Result<RootRequest, String> {
        if self.config.host.trim().is_empty() {
            return Err("Select or add a TV on Devices first.".to_string());
        }
        let sdb = if !self.config.sdb_path.trim().is_empty() {
            let p = PathBuf::from(self.config.sdb_path.trim());
            if p.is_file() {
                p
            } else {
                discover_sdb(&self.config).ok_or_else(|| {
                    "configured SDB path does not exist and no fallback was found".to_string()
                })?
            }
        } else {
            discover_sdb(&self.config)
                .ok_or_else(|| "SDB binary not found. Set its path in Settings.".to_string())?
        };
        let mut req = RootRequest::from_config(&self.config, sdb);
        let methods: Vec<crate::model::ProfileMethod> = if let Some(probe) = &self.probe {
            if !probe.methods.is_empty() {
                probe.methods.iter().map(|m| m.to_method()).collect()
            } else {
                probe
                    .profile_id
                    .as_ref()
                    .and_then(|id| self.profiles.iter().find(|p| &p.id == id))
                    .map(|p| p.effective_methods())
                    .unwrap_or_default()
            }
        } else {
            self.active_profile()
                .map(|p| p.effective_methods())
                .unwrap_or_default()
        };
        req.methods = if methods.is_empty() {
            vec![default_method(&self.runtime())]
        } else {
            methods
        };
        Ok(req)
    }

    fn active_sign_template(&self) -> Option<String> {
        if !self.config.sign_command.trim().is_empty() {
            Some(self.config.sign_command.trim().to_string())
        } else {
            home::detect_sign_command()
        }
    }

    fn reset_tv_tools(&mut self) {
        self.probe = None;
        self.probe_error = None;
        self.root_proof = None;
        self.root_error = None;
        self.scan = None;
        self.scan_error = None;
        self.telemetry_result = None;
        self.telemetry_error = None;
        self.home_state = None;
        self.home_error = None;
        self.install_result = None;
        self.install_error = None;
        self.home_set_result = None;
        self.home_action_error = None;
        self.launch_result = None;
        self.removal_report = None;
        self.removal_error = None;
        self.remote_result = None;
        self.remote_error = None;
        self.view.home_previous_op = None;
        self.view.selected_packages.clear();
        self.view.home_target_input.clear();
        self.view.confirm_apply = false;
        self.view.undo_pending = None;
        self.view.home_modal = HomeModal::None;
    }

    fn spawn<F>(&mut self, kind: TaskKind, _label: &str, work: F)
    where
        F: FnOnce(Sender<BgMsg>, &mut dyn FnMut(&str)) + Send + 'static,
    {
        if self.busy() {
            self.toast("Another TV tool task is already running.", true);
            return;
        }
        let _ = kind;
        let tx = self.tx.clone();
        self.task = Some(TaskInfo);
        let tx_log = tx.clone();
        std::thread::spawn(move || {
            let mut log = |msg: &str| {
                let _ = tx_log.send(BgMsg::Log(msg.to_string()));
            };
            work(tx, &mut log);
        });
    }

    fn start_probe(&mut self) {
        let config = self.config.clone();
        let profiles = self.profiles.clone();
        self.probe_error = None;
        let device = self.active_name();
        self.add_activity(&device, "Probe started");
        self.spawn(TaskKind::Probe, "Probing TV", move |tx, log| {
            let report = perform_probe(&config, &profiles, log);
            let _ = tx.send(BgMsg::Probe(Ok(report)));
        });
    }

    fn start_exploit(&mut self) {
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        self.root_error = None;
        let device = self.active_name();
        self.add_activity(&device, "Root acquisition started");
        self.spawn(TaskKind::Exploit, "Obtaining root", move |tx, log| {
            let cmd =
                "id; echo '---'; uname -a; echo '---'; cat /proc/self/attr/current 2>/dev/null";
            let result = perform_root_exec(&req, &runtime, cmd, log);
            let _ = tx.send(BgMsg::Exploit(result));
        });
    }

    fn start_scan(&mut self) {
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        self.scan_error = None;
        let device = self.active_name();
        self.add_activity(&device, "Telemetry scan started");
        self.spawn(
            TaskKind::TelemetryScan,
            "Scanning telemetry state",
            move |tx, log| {
                let result = perform_scan(&target, &req, &runtime, log);
                let _ = tx.send(BgMsg::TelemetryScan(result));
            },
        );
    }

    fn start_apply(&mut self, dry_run: bool) {
        let Some(scan) = self.scan.clone() else {
            self.toast("Scan telemetry first.", true);
            return;
        };
        let groups: Vec<String> = self.view.selected_groups.iter().cloned().collect();
        if !dry_run && groups.is_empty() {
            self.toast("Select at least one telemetry group.", true);
            return;
        }
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        self.telemetry_error = None;
        self.view.confirm_apply = false;
        let label = if dry_run {
            "Telemetry dry-run"
        } else {
            "Telemetry cleanup"
        };
        let device = self.active_name();
        self.add_activity(&device, format!("{label} started"));
        self.spawn(TaskKind::TelemetryApply, label, move |tx, log| {
            let result = perform_apply(&target, &req, &runtime, &scan, &groups, dry_run, log);
            let _ = tx.send(BgMsg::TelemetryApply { dry_run, result });
        });
    }

    fn start_undo(&mut self, path: PathBuf, content: String) {
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        let label = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "undo".to_string());
        self.telemetry_error = None;
        self.view.undo_pending = None;
        let device = self.active_name();
        self.add_activity(&device, "Telemetry undo started");
        self.spawn(
            TaskKind::TelemetryUndo,
            "Restoring telemetry undo",
            move |tx, log| {
                let result = perform_undo(&target, &req, &runtime, &content, &label, log);
                let _ = tx.send(BgMsg::TelemetryUndo { label, result });
            },
        );
    }

    fn start_home_scan(&mut self) {
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        self.home_error = None;
        let device = self.active_name();
        self.add_activity(&device, "Home & Apps scan started");
        self.spawn(
            TaskKind::HomeScan,
            "Scanning Home & Apps",
            move |tx, log| {
                let result = perform_home_scan(&target, &req, &runtime, log);
                let _ = tx.send(BgMsg::HomeScan(result));
            },
        );
    }

    fn inspect_wgt(&mut self, path_text: String) {
        let text = path_text.trim().to_string();
        if text.is_empty() {
            self.view.wgt_info = None;
            self.view.wgt_error = Some("Choose a .wgt file.".to_string());
            return;
        }
        match home::inspect_wgt(&PathBuf::from(&text)) {
            Ok(info) => {
                self.view.wgt_error = info.error.clone();
                self.view.wgt_info = Some(info);
            }
            Err(e) => {
                self.view.wgt_info = None;
                self.view.wgt_error = Some(e.clone());
                self.toast(format!("WGT inspect failed: {e}"), true);
            }
        }
    }

    fn start_wgt_sign(&mut self) {
        let path_text = self.view.wgt_path_input.trim().to_string();
        if path_text.is_empty() {
            self.toast("Choose an unsigned .wgt file first.", true);
            return;
        }
        let template = match self.active_sign_template() {
            Some(t) => t,
            None => {
                self.toast("No signer configured. See Settings → Widgets.", true);
                return;
            }
        };
        let input = PathBuf::from(path_text);
        let device = self.active_name();
        self.add_activity(&device, "Signing WGT locally");
        self.spawn(TaskKind::HomeSign, "Signing WGT locally", move |tx, log| {
            let result = home::sign_wgt(&template, &input, None, log);
            let _ = tx.send(BgMsg::HomeSign(result));
        });
    }

    fn start_provision_certs(&mut self) {
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let device = self.active_name();
        self.add_activity(&device, "Provisioning signer certs");
        self.spawn(
            TaskKind::HomeProvision,
            "Provisioning signer certs",
            move |tx, log| {
                let result = home::provision_signer_from_tv(&req, &runtime, log);
                let _ = tx.send(BgMsg::HomeProvision(result));
            },
        );
    }

    fn start_wgt_install(&mut self) {
        let Some(info) = self.view.wgt_info.clone() else {
            self.toast("Inspect a valid .wgt first.", true);
            return;
        };
        if let Some(err) = &info.error {
            self.toast(format!("WGT is invalid: {err}"), true);
            return;
        }
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        let path = PathBuf::from(&info.path);
        self.install_error = None;
        self.view.home_modal = HomeModal::None;
        let device = self.active_name();
        self.add_activity(
            &device,
            format!(
                "Installing WGT {}",
                info.package_id.as_deref().unwrap_or("?")
            ),
        );
        self.spawn(TaskKind::HomeInstall, "Installing WGT", move |tx, log| {
            let result = perform_install_wgt(&target, &req, &runtime, &path, log);
            let _ = tx.send(BgMsg::HomeInstall(result));
        });
    }

    fn start_remove_packages(&mut self, ids: Vec<String>, dry_run: bool) {
        let Some(state) = self.home_state.clone() else {
            self.toast("Scan Software first.", true);
            return;
        };
        if let Err(error) = home::selected_removable_packages(&state, &ids) {
            self.toast(error, true);
            return;
        }
        let req = match self.root_request() {
            Ok(req) => req,
            Err(error) => {
                self.toast(error, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        self.removal_error = None;
        let device = self.active_name();
        let verb = if dry_run { "Previewing" } else { "Removing" };
        self.add_activity(&device, format!("{verb} {} selected packages", ids.len()));
        self.spawn(TaskKind::HomeRemove, verb, move |tx, log| {
            let report =
                home::perform_remove_packages(&target, &req, &runtime, &state, &ids, dry_run, log);
            let _ = tx.send(BgMsg::HomeRemove(report));
        });
    }

    fn start_remote_key(&mut self, id: String) {
        let req = match self.root_request() {
            Ok(req) => req,
            Err(error) => {
                self.remote_error = Some(error.clone());
                self.toast(error, true);
                return;
            }
        };
        let runtime = self.runtime();
        self.remote_error = None;
        let device = self.active_name();
        self.add_activity(&device, format!("Remote key {id}"));
        self.spawn(TaskKind::RemoteKey, "Sending remote key", move |tx, log| {
            let result = remote::perform_root_key(&req, &runtime, &id, log);
            let _ = tx.send(BgMsg::RemoteKey(result));
        });
    }

    fn start_remote_wake(&mut self) {
        let mac = self
            .store
            .active_snapshot()
            .and_then(|snapshot| snapshot.info.as_ref())
            .and_then(|info| info.wifi_mac.clone());
        let Some(mac) = mac else {
            self.remote_error =
                Some("No saved TV Wi-Fi MAC. Refresh the TV while it is on first.".to_string());
            return;
        };
        self.remote_error = None;
        let device = self.active_name();
        self.add_activity(&device, "Sending wake packet");
        self.spawn(
            TaskKind::RemoteWake,
            "Sending wake packet",
            move |tx, _log| {
                let result = remote::send_wake(&mac);
                let _ = tx.send(BgMsg::RemoteWake(result));
            },
        );
    }

    fn start_home_set(&mut self, target_app: String, startup: bool) {
        if !home::valid_app_id(&target_app) {
            self.toast(format!("Invalid application id '{target_app}'."), true);
            return;
        }
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        if let Some(state) = &self.home_state {
            let current = state.current_home().to_string();
            if current != "unknown" && current != target_app {
                self.view.home_previous_op = Some(current);
            }
        }
        self.home_action_error = None;
        self.view.home_modal = HomeModal::None;
        let device = self.active_name();
        self.add_activity(&device, format!("Changing Home to {target_app}"));
        let app_for_task = target_app.clone();
        self.spawn(TaskKind::HomeSet, "Changing Home", move |tx, log| {
            let result = perform_set_home(&target, &req, &runtime, &app_for_task, startup, log);
            let _ = tx.send(BgMsg::HomeSet {
                target_app: app_for_task,
                startup,
                result,
            });
        });
    }

    fn start_home_launch(&mut self, app_id: String) {
        if !home::valid_app_id(&app_id) {
            self.toast(format!("Invalid application id '{app_id}'."), true);
            return;
        }
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        let target = self.config.host.clone();
        let app_for_task = app_id.clone();
        self.home_action_error = None;
        let device = self.active_name();
        self.add_activity(&device, format!("Launching {app_id}"));
        self.spawn(TaskKind::HomeLaunch, "Launching app", move |tx, log| {
            let result = perform_launch_app(&target, &req, &runtime, &app_for_task, log);
            let _ = tx.send(BgMsg::HomeLaunch {
                app_id: app_for_task,
                result,
            });
        });
    }

    fn start_shell(&mut self, command: String) {
        let command = command.trim().to_string();
        if command.is_empty() {
            return;
        }
        let req = match self.root_request() {
            Ok(r) => r,
            Err(e) => {
                self.view.shell_lines.push(ShellLine {
                    kind: ShellLineKind::Error,
                    text: e.clone(),
                });
                self.toast(e, true);
                return;
            }
        };
        let runtime = self.runtime();
        if self
            .view
            .shell_history
            .last()
            .map(|s| s != &command)
            .unwrap_or(true)
        {
            self.view.shell_history.push(command.clone());
        }
        self.view.shell_history_idx = None;
        self.view.shell_lines.push(ShellLine {
            kind: ShellLineKind::Command,
            text: command.clone(),
        });
        self.view.shell_input.clear();
        let sent_cmd = command.clone();
        self.spawn(TaskKind::Shell, "Root shell command", move |tx, log| {
            let result = perform_root_exec(&req, &runtime, &sent_cmd, log);
            let _ = tx.send(BgMsg::Shell {
                command: sent_cmd,
                result,
            });
        });
    }

    fn start_network_scan(&mut self) {
        if self.scan_running {
            return;
        }
        let range = self.store.settings_or_default().scan_range;
        let timeout_ms = self.store.timeout_ms;
        self.scan_running = true;
        let tx = self.tx.clone();
        let tx_log = tx.clone();
        std::thread::spawn(move || {
            let mut log = |msg: &str| {
                let _ = tx_log.send(BgMsg::Log(msg.to_string()));
            };
            let range_opt = if range.trim().is_empty() {
                None
            } else {
                Some(range.trim())
            };
            let result = discover_tvs(range_opt, timeout_ms, &mut log);
            let _ = tx.send(BgMsg::Discover(result));
        });
    }

    fn start_add_device(&mut self, ip: String) {
        if self.add_running {
            return;
        }
        let timeout_ms = self.store.timeout_ms;
        self.add_running = true;
        let tx = self.tx.clone();
        let ip_for_task = ip.clone();
        std::thread::spawn(move || {
            let result = manager::fetch_device_info(&ip_for_task, timeout_ms);
            let _ = tx.send(BgMsg::AddDevice {
                ip: ip_for_task,
                result,
            });
        });
    }

    fn start_refresh(&mut self, manual: bool) {
        let Some(ip) = self
            .store
            .active_ip
            .as_ref()
            .filter(|ip| !ip.trim().is_empty())
        else {
            return;
        };
        if let Some(state) = &mut self.refreshing {
            let manual = manual || matches!(state, RefreshState::Queued { manual: true });
            *state = RefreshState::Queued { manual };
            return;
        }
        let ip = ip.clone();
        let timeout_ms = self.store.timeout_ms;
        self.refreshing = Some(RefreshState::Running);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result = manager::fetch_snapshot(&ip, timeout_ms);
            let _ = tx.send(BgMsg::Refresh { ip, manual, result });
        });
    }

    fn start_app_action(&mut self, key: &str, close: bool) {
        let Some(active_ip) = self.store.active_ip.clone() else {
            self.toast("Select a TV first.", true);
            return;
        };
        if !self.store.active_is_online() {
            self.toast("TV is offline. Refresh first.", true);
            return;
        }
        let Some(preset) = manager::preset(key) else {
            return;
        };
        if self.action_running.is_some() {
            return;
        }
        let timeout_ms = self.store.timeout_ms.max(4000);
        self.action_running = Some((active_ip.clone(), key.to_string()));
        let key_owned = key.to_string();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result = manager::app_action(&active_ip, preset, close, timeout_ms);
            let _ = tx.send(BgMsg::AppAction {
                ip: active_ip,
                preset_key: key_owned,
                close,
                result,
            });
        });
    }

    fn select_device(&mut self, ip: &str) {
        if self.store.active_ip.as_deref() == Some(ip) {
            return;
        }
        if self.store.select_device(ip) {
            self.config.host = ip.to_string();
            self.draft.host = ip.to_string();
            let _ = save_config(&self.config);
            self.store_dirty = true;
            self.reset_tv_tools();
            self.view.manual_ip = ip.to_string();
            let name = self.device_label(ip);
            self.add_activity(&name, "Selected as active TV");
            self.start_refresh(true);
        }
    }

    fn remove_device(&mut self, ip: &str) {
        let was_active = self.store.active_ip.as_deref() == Some(ip);
        let name = self.device_label(ip);
        self.store.remove_device(ip);
        self.store_dirty = true;
        self.add_activity(&name, "Removed from Devices");
        if was_active {
            let new_active = self.store.ensure_active();
            self.config.host = new_active.clone().unwrap_or_default();
            self.draft.host = self.config.host.clone();
            let _ = save_config(&self.config);
            self.view.manual_ip = self.config.host.clone();
            self.reset_tv_tools();
            if let Some(ip) = new_active {
                let title = self.device_label(&ip);
                self.add_activity(&title, "Selected as active TV");
                self.start_refresh(true);
            }
        }
    }

    fn clear_target(&mut self) {
        self.config.host.clear();
        self.draft.host.clear();
        let _ = save_config(&self.config);
        self.reset_tv_tools();
        self.view.page = Page::Devices;
        self.add_activity("System", "Cleared active TV target");
    }

    fn refresh_setup(&mut self) {
        self.setup = detect_system(&self.config);
        let ready = self.setup.ready_to_root;
        self.view.setup_msg = Some(if ready {
            "Required tools are ready.".to_string()
        } else {
            "Required tools are still missing.".to_string()
        });
        self.toast(self.view.setup_msg.clone().unwrap_or_default(), !ready);
    }

    fn poll_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle_msg(msg);
        }
    }

    fn handle_msg(&mut self, msg: BgMsg) {
        match msg {
            BgMsg::Log(line) => {
                self.view
                    .task_log
                    .push(format!("{}  {}", format_clock(now_unix()), line));
            }
            BgMsg::Probe(result) => {
                self.task = None;
                match result {
                    Ok(report) => {
                        let ready = report.ready_to_exploit;
                        let title = report
                            .device
                            .as_ref()
                            .map(|d| format!("{} · {}", d.display_name(), d.display_model()))
                            .unwrap_or_else(|| "device API offline".to_string());
                        let msg = if ready {
                            format!("Probe ready: {title}")
                        } else {
                            format!("Probe blocked: {title}")
                        };
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !ready);
                        self.probe = Some(report);
                        self.probe_error = None;
                    }
                    Err(e) => {
                        self.probe_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Probe failed: {e}"));
                        self.toast(format!("Probe failed: {e}"), true);
                    }
                }
            }
            BgMsg::Exploit(result) => {
                self.task = None;
                match result {
                    Ok(proof) => {
                        let ok = proof.authenticated_root;
                        let cleanup_ok = proof.cleanup.all_absent();
                        let msg = if ok && cleanup_ok {
                            format!(
                                "Root verified: uid=0 ({}) · {:?}",
                                proof.smack.as_deref().unwrap_or("?"),
                                proof.method
                            )
                        } else if ok {
                            format!("Root verified, cleanup needs attention ({})", proof.package)
                        } else {
                            "Root ran but uid=0 was not verified".to_string()
                        };
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !ok || !cleanup_ok);
                        self.root_error = None;
                        self.root_proof = Some(proof);
                    }
                    Err(e) => {
                        self.root_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Root failed: {e}"));
                        self.toast(format!("Root failed: {e}"), true);
                    }
                }
            }
            BgMsg::TelemetryScan(result) => {
                self.task = None;
                match result {
                    Ok((scan, proof)) => {
                        let msg = format!(
                            "Telemetry: {} packages, {} app rows ({} disabled)",
                            scan.packages.len(),
                            scan.total_apps,
                            scan.disabled_count
                        );
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, false);
                        self.scan = Some(scan);
                        self.scan_error = None;
                        if !proof.cleanup.all_absent() {
                            self.add_activity(
                                &device,
                                "Warning: cleanup not fully verified after scan",
                            );
                        }
                    }
                    Err(e) => {
                        self.scan_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Telemetry scan failed: {e}"));
                        self.toast(format!("Telemetry scan failed: {e}"), true);
                    }
                }
            }
            BgMsg::TelemetryApply { dry_run, result } => {
                self.task = None;
                match result {
                    Ok((res, _proof)) => {
                        let has_error = res.apps_failed > 0 || res.unit_stop_failures > 0;
                        let msg = if dry_run {
                            format!(
                                "Dry run: {} app IDs would be disabled, {} already off; {} markers, {} masks",
                                res.apps_disabled,
                                res.apps_already_disabled,
                                res.markers_created,
                                res.units_masked
                            )
                        } else if has_error {
                            format!(
                                "Cleanup finished with errors: {} app, {} stop failures",
                                res.apps_failed, res.unit_stop_failures
                            )
                        } else {
                            format!(
                                "Cleanup applied: {} apps disabled, {} already off; {} markers; {} units masked",
                                res.apps_disabled,
                                res.apps_already_disabled,
                                res.markers_created,
                                res.units_masked
                            )
                        };
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, has_error);
                        self.telemetry_error = None;
                        self.view.latest_undo = latest_undo();
                        let should_rescan = !dry_run && !has_error;
                        self.telemetry_result = Some(res);
                        if should_rescan {
                            self.start_scan();
                        }
                    }
                    Err(e) => {
                        self.telemetry_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Cleanup failed: {e}"));
                        self.toast(format!("Cleanup failed: {e}"), true);
                    }
                }
            }
            BgMsg::TelemetryUndo { label, result } => {
                self.task = None;
                match result {
                    Ok((res, _proof)) => {
                        let msg = format!(
                            "Undo restored {label} ({} disabled rows remain)",
                            res.db_disabled_rows_after
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "?".to_string())
                        );
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, false);
                        self.telemetry_error = None;
                        self.telemetry_result = Some(res);
                        self.start_scan();
                    }
                    Err(e) => {
                        self.telemetry_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Undo failed: {e}"));
                        self.toast(format!("Undo failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeScan(result) => {
                self.task = None;
                match result {
                    Ok((state, proof)) => {
                        let wgt_count = state.packages.iter().filter(|p| p.kind == "wgt").count();
                        let msg = format!(
                            "Home: {} · {} apps · {} widgets",
                            state.current_home(),
                            state.apps.len(),
                            wgt_count
                        );
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !proof.cleanup.all_absent());
                        if (self.view.home_target_input.trim().is_empty()
                            || self.home_state.is_none())
                            && state.current_home() != "unknown"
                        {
                            self.view.home_target_input = state.current_home().to_string();
                        }
                        self.view.selected_packages.retain(|id| {
                            state.packages.iter().any(|pkg| {
                                &pkg.id == id && home::package_removal_block(&state, pkg).is_none()
                            })
                        });
                        self.home_state = Some(state);
                        self.home_error = None;
                    }
                    Err(e) => {
                        self.home_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Home scan failed: {e}"));
                        self.toast(format!("Home scan failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeSign(result) => {
                self.task = None;
                match result {
                    Ok((info, path)) => {
                        let msg = format!("Signed widget: {}", path.display());
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, false);
                        self.view.wgt_path_input = path.display().to_string();
                        self.view.wgt_error = info.error.clone();
                        self.view.wgt_info = Some(info);
                    }
                    Err(e) => {
                        let device = self.active_name();
                        self.add_activity(&device, format!("WGT sign failed: {e}"));
                        self.toast(format!("WGT sign failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeProvision(result) => {
                self.task = None;
                match result {
                    Ok(msg) => {
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, false);
                    }
                    Err(e) => {
                        let device = self.active_name();
                        self.add_activity(&device, format!("Cert provisioning failed: {e}"));
                        self.toast(format!("Cert provisioning failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeInstall(result) => {
                self.task = None;
                match result {
                    Ok((res, proof)) => {
                        let msg = if res.verified {
                            format!(
                                "Installed {} ({}) · pkgcmd rc {:?}",
                                res.app_id, res.package_id, res.pkgcmd_rc
                            )
                        } else {
                            format!(
                                "Install finished but not verified: {} ({})",
                                res.app_id, res.package_id
                            )
                        };
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !res.verified || !proof.cleanup.all_absent());
                        let verified = res.verified;
                        self.install_result = Some(res);
                        self.install_error = None;
                        if verified {
                            self.start_home_scan();
                        }
                    }
                    Err(e) => {
                        self.install_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("WGT install failed: {e}"));
                        self.toast(format!("WGT install failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeRemove(result) => {
                self.task = None;
                match result {
                    Ok((report, proof)) => {
                        let removed = report
                            .entries
                            .iter()
                            .filter(|entry| entry.status == RemovalStatus::Removed)
                            .count();
                        let skipped = report
                            .entries
                            .iter()
                            .filter(|entry| entry.status == RemovalStatus::Skipped)
                            .count();
                        let failed = report
                            .entries
                            .iter()
                            .filter(|entry| entry.status == RemovalStatus::Failed)
                            .count();
                        let message = if report.dry_run {
                            format!(
                                "Removal preview: {} eligible, {skipped} protected or unavailable",
                                report
                                    .entries
                                    .iter()
                                    .filter(|entry| entry.status == RemovalStatus::WouldRemove)
                                    .count()
                            )
                        } else {
                            format!("Software removal: {removed} verified, {skipped} skipped, {failed} failed")
                        };
                        let device = self.active_name();
                        self.add_activity(&device, &message);
                        self.toast(&message, failed > 0 || !proof.cleanup.all_absent());
                        let dry_run = report.dry_run;
                        self.removal_report = Some(report);
                        self.removal_error = None;
                        if !dry_run {
                            self.view.selected_packages.clear();
                            self.start_home_scan();
                        }
                    }
                    Err(error) => {
                        self.removal_error = Some(error.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Software removal failed: {error}"));
                        self.toast(format!("Software removal failed: {error}"), true);
                    }
                }
            }
            BgMsg::RemoteKey(result) => {
                self.task = None;
                match result {
                    Ok((key, proof)) => {
                        let message = if key.accepted {
                            format!("Remote key {} accepted", key.id)
                        } else {
                            format!("Remote key {} was not accepted", key.id)
                        };
                        self.remote_error = (!key.accepted).then_some(message.clone());
                        self.remote_result = Some(key);
                        let device = self.active_name();
                        self.add_activity(&device, &message);
                        self.toast(
                            message,
                            !self.remote_result.as_ref().is_some_and(|key| key.accepted)
                                || !proof.cleanup.all_absent(),
                        );
                    }
                    Err(error) => {
                        self.remote_error = Some(error.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Remote failed: {error}"));
                        self.toast(format!("Remote failed: {error}"), true);
                    }
                }
            }
            BgMsg::RemoteWake(result) => {
                self.task = None;
                match result {
                    Ok(()) => {
                        self.toast("Wake packet sent; check TV power state.", false);
                        self.start_refresh(false);
                    }
                    Err(error) => {
                        self.remote_error = Some(error.clone());
                        self.toast(format!("Wake failed: {error}"), true);
                    }
                }
            }
            BgMsg::HomeSet {
                target_app,
                startup,
                result,
            } => {
                self.task = None;
                match result {
                    Ok((res, proof)) => {
                        let success = res.success && proof.cleanup.all_absent();
                        let msg = if res.success {
                            format!(
                                "Home set to {target_app} (startup={startup}): {}",
                                res.home_op_after.as_deref().unwrap_or("?")
                            )
                        } else {
                            format!("Home change to {target_app} did not verify")
                        };
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !success);
                        self.home_set_result = Some(res);
                        self.home_action_error = None;
                        if success {
                            self.start_home_scan();
                        }
                    }
                    Err(e) => {
                        self.home_action_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("Home change failed: {e}"));
                        self.toast(format!("Home change failed: {e}"), true);
                    }
                }
            }
            BgMsg::HomeLaunch { app_id, result } => {
                self.task = None;
                match result {
                    Ok((res, proof)) => {
                        let ok = res.launch_rc == Some(0);
                        let msg = format!(
                            "Launched {app_id}: rc {:?} · foreground {}",
                            res.launch_rc,
                            res.foreground_appid.as_deref().unwrap_or("?")
                        );
                        let device = self.active_name();
                        self.add_activity(&device, msg.clone());
                        self.toast(msg, !ok || !proof.cleanup.all_absent());
                        if let (Some(fg), Some(state)) =
                            (res.foreground_appid.clone(), self.home_state.as_mut())
                        {
                            if !fg.is_empty() {
                                state.foreground_appid = Some(fg);
                            }
                        }
                        self.launch_result = Some(res);
                        self.home_action_error = None;
                    }
                    Err(e) => {
                        self.home_action_error = Some(e.clone());
                        let device = self.active_name();
                        self.add_activity(&device, format!("App launch failed: {e}"));
                        self.toast(format!("App launch failed: {e}"), true);
                    }
                }
            }
            BgMsg::Shell { command, result } => {
                self.task = None;
                match result {
                    Ok(proof) => {
                        if proof.authenticated_root {
                            let out = proof.command_output.trim_end_matches('\n');
                            self.view.shell_lines.push(ShellLine {
                                kind: ShellLineKind::Output,
                                text: if out.trim().is_empty() {
                                    "(no output)".to_string()
                                } else {
                                    out.to_string()
                                },
                            });
                        } else {
                            self.view.shell_lines.push(ShellLine {
                                kind: ShellLineKind::Error,
                                text: format!("uid=0 not verified\n{}", proof.command_output),
                            });
                        }
                        if !proof.cleanup.all_absent() {
                            self.view.shell_lines.push(ShellLine {
                                kind: ShellLineKind::Error,
                                text: "Warning: staging cleanup was not fully verified".to_string(),
                            });
                        }
                        let device = self.active_name();
                        self.add_activity(
                            &device,
                            format!(
                                "Shell `{}` · root={} · cleanup={}",
                                truncate(&command, 48),
                                proof.authenticated_root,
                                proof.cleanup.all_absent()
                            ),
                        );
                    }
                    Err(e) => {
                        self.view.shell_lines.push(ShellLine {
                            kind: ShellLineKind::Error,
                            text: e.clone(),
                        });
                        let device = self.active_name();
                        self.add_activity(&device, format!("Shell failed: {e}"));
                    }
                }
            }
            BgMsg::Discover(result) => {
                self.scan_running = false;
                match result {
                    Ok(report) => {
                        let now = now_unix();
                        let found: Vec<DiscoveredTv> = report.found.clone();
                        let count = found.len();
                        let mut new_count = 0usize;
                        let mut chosen: Option<String> = None;
                        for tv in &found {
                            let info = info_from_discovered(tv);
                            if self.store.upsert_device(&tv.ip, Some(&info), now) {
                                new_count += 1;
                            }
                            if chosen.is_none() {
                                chosen = Some(tv.ip.clone());
                            }
                        }
                        if let Some(ip) = self.store.ensure_active() {
                            if found.iter().any(|t| t.ip == ip) {
                                chosen = Some(ip);
                            }
                        }
                        if self.store.active_ip.is_none() {
                            if let Some(ip) = &chosen {
                                self.store.select_device(ip);
                            }
                        }
                        if let Some(ip) = self.store.ensure_active() {
                            self.config.host = ip.clone();
                            self.draft.host = ip;
                            let _ = save_config(&self.config);
                        }
                        self.store_dirty = true;
                        if count == 0 {
                            self.add_activity(
                                "System",
                                format!(
                                    "Scan finished: no TVs found ({} hosts)",
                                    report.scanned_hosts
                                ),
                            );
                            self.toast("No TVs found on the local network.", true);
                        } else {
                            self.add_activity(
                                "System",
                                format!(
                                    "Scan found {count} TV(s) in {} host(s){}",
                                    report.scanned_hosts,
                                    if new_count > 0 {
                                        format!(" · {new_count} new")
                                    } else {
                                        String::new()
                                    }
                                ),
                            );
                            if let Some(ip) = self.store.active_ip.clone() {
                                let name = self.device_label(&ip);
                                self.add_activity(&name, "Found on local network");
                                self.start_refresh(true);
                            }
                            self.toast(format!("Found {count} TV(s)."), false);
                        }
                    }
                    Err(e) => {
                        self.add_activity("System", format!("Scan failed: {e}"));
                        self.toast(format!("Scan failed: {e}"), true);
                    }
                }
            }
            BgMsg::Refresh { ip, manual, result } => {
                match self.refreshing.take() {
                    Some(RefreshState::Queued { manual }) => {
                        self.start_refresh(manual);
                        return;
                    }
                    None | Some(RefreshState::Discard) => return,
                    Some(RefreshState::Running) => {
                        if self.store.active_ip.as_deref() != Some(&ip) {
                            return;
                        }
                    }
                }
                let now = now_unix();
                let previous = self.store.active_snapshot();
                let was_online = previous.is_some_and(DeviceSnapshot::online);
                let had_success = previous.is_some_and(|s| s.last_success.is_some());
                let name = self.device_label(&ip);
                match result {
                    Ok((info, apps)) => {
                        self.store.apply_snapshot_success(&ip, info, apps, now);
                        self.store_dirty = true;
                        if !had_success {
                            self.add_activity(&name, "Connected and cached device info");
                        } else if !was_online {
                            self.add_activity(&name, "Back online");
                        }
                        if manual {
                            self.toast(format!("{name} refreshed"), false);
                        }
                    }
                    Err(e) => {
                        self.store.apply_snapshot_error(&ip, e.clone(), now);
                        self.store_dirty = true;
                        self.add_activity(&name, format!("Refresh failed: {}", truncate(&e, 100)));
                        if manual {
                            self.toast(format!("Refresh failed: {e}"), true);
                        }
                    }
                }
            }
            BgMsg::AddDevice { ip, result } => {
                self.add_running = false;
                match result {
                    Ok(info) => {
                        let now = now_unix();
                        let name = info.display_name().to_string();
                        self.store.upsert_device(&ip, Some(&info), now);
                        self.store.select_device(&ip);
                        self.config.host = ip.clone();
                        self.draft.host = ip.clone();
                        let _ = save_config(&self.config);
                        self.store_dirty = true;
                        self.reset_tv_tools();
                        self.view.manual_ip = ip.clone();
                        self.add_activity(&name, format!("Added TV at {ip}"));
                        self.toast(format!("Added {name}"), false);
                        self.start_refresh(true);
                    }
                    Err(e) => {
                        self.add_activity("System", format!("Add {ip} failed: {e}"));
                        self.toast(format!("Could not reach {ip}: {e}"), true);
                    }
                }
            }
            BgMsg::AppAction {
                ip,
                preset_key,
                close,
                result,
            } => {
                self.action_running = None;
                let title = manager::preset(&preset_key)
                    .map(|p| p.title)
                    .unwrap_or(&preset_key)
                    .to_string();
                let name = self.device_label(&ip);
                match result {
                    Ok(()) => {
                        let verb = if close { "Closed" } else { "Launched" };
                        self.add_activity(&name, format!("{verb} {title}"));
                        self.toast(format!("{verb} {title}"), false);
                        if self.store.active_ip.as_deref() == Some(ip.as_str()) {
                            self.start_refresh(false);
                        }
                    }
                    Err(e) => {
                        let verb = if close { "Close" } else { "Launch" };
                        self.add_activity(
                            &name,
                            format!("{verb} {title} failed: {}", truncate(&e, 100)),
                        );
                        self.toast(format!("{verb} {title} failed: {e}"), true);
                    }
                }
            }
        }
    }

    fn apply_actions(&mut self, actions: Vec<UiAction>) {
        for action in actions {
            match action {
                UiAction::SetPage(page) => self.view.page = page,
                UiAction::SelectDevice(ip) => self.select_device(&ip),
                UiAction::RemoveDevice(ip) => self.remove_device(&ip),
                UiAction::ScanNetwork { range } => {
                    let range = range.trim().to_string();
                    if range != self.store.scan_range {
                        self.store.scan_range = range.clone();
                        self.store_dirty = true;
                    }
                    self.view.scan_range_input = range;
                    self.start_network_scan();
                }
                UiAction::AddManualIp(text) => match manager::validate_manual_ip(&text) {
                    Ok(ip) => self.start_add_device(ip),
                    Err(e) => self.toast(e, true),
                },
                UiAction::RefreshActive => self.start_refresh(true),
                UiAction::AppAction { key, close } => self.start_app_action(&key, close),
                UiAction::UpdateManagerSettings {
                    auto_refresh_secs,
                    timeout_ms,
                    compact_rows,
                    auto_scan_on_start,
                } => {
                    self.store.auto_refresh_secs = auto_refresh_secs;
                    self.store.timeout_ms = timeout_ms.clamp(300, 10_000);
                    self.store.compact_rows = compact_rows;
                    self.store.auto_scan_on_start = auto_scan_on_start;
                    self.store_dirty = true;
                }
                UiAction::ApplyScanRange(range) => {
                    let range = range.trim().to_string();
                    self.store.scan_range = range.clone();
                    self.view.scan_range_input = range;
                    self.store_dirty = true;
                    self.toast("Scan range updated", false);
                }
                UiAction::ClearCache => {
                    self.store.clear_cache();
                    if self.refreshing.is_some() {
                        self.refreshing = Some(RefreshState::Discard);
                    }
                    self.add_activity("System", "Cleared cached device data");
                    self.store_dirty = true;
                    self.toast("Cached device data cleared", false);
                }
                UiAction::ClearTaskLog => self.view.task_log.lines.clear(),
                UiAction::Probe => self.start_probe(),
                UiAction::Exploit => self.start_exploit(),
                UiAction::TelemetryScan => self.start_scan(),
                UiAction::TelemetryDryRun => self.start_apply(true),
                UiAction::TelemetryApply => self.start_apply(false),
                UiAction::TelemetryUndo { path, content } => self.start_undo(path, content),
                UiAction::HomeScan => self.start_home_scan(),
                UiAction::InspectWgt(path) => self.inspect_wgt(path),
                UiAction::SignWgt => self.start_wgt_sign(),
                UiAction::ProvisionCerts => self.start_provision_certs(),
                UiAction::InstallWgt => self.start_wgt_install(),
                UiAction::RemovePackages { ids, dry_run } => {
                    self.start_remove_packages(ids, dry_run)
                }
                UiAction::RemoteKey(id) => self.start_remote_key(id),
                UiAction::RemoteWake => self.start_remote_wake(),
                UiAction::HomeSet { target, startup } => self.start_home_set(target, startup),
                UiAction::HomeLaunch { app_id } => self.start_home_launch(app_id),
                UiAction::ShellRun(cmd) => self.start_shell(cmd),
                UiAction::ReloadProfiles => {
                    self.profiles = load_profiles();
                    self.view.profiles_msg =
                        Some(format!("{} profiles loaded", self.profiles.len()));
                }
                UiAction::RefreshSetup => self.refresh_setup(),
                UiAction::DetectSdb => match discover_sdb(&self.config) {
                    Some(p) => {
                        self.draft.sdb_path = p.display().to_string();
                        self.view.settings_msg = Some(format!("Detected SDB: {}", p.display()));
                    }
                    None => self.toast("SDB not found in usual locations.", true),
                },
                UiAction::DetectSigner => match home::detect_sign_command() {
                    Some(cmd) => {
                        self.draft.sign_command = cmd.clone();
                        self.view.settings_msg = Some(format!("Detected signer: {cmd}"));
                    }
                    None => self.toast(
                        "No signer detected. Provision certs after root or set a command.",
                        true,
                    ),
                },
                UiAction::UpdateDraft(draft) => self.draft = *draft,
                UiAction::SaveSettings => self.save_settings(),
                UiAction::ForgetTarget => self.clear_target(),
            }
        }
    }

    fn save_settings(&mut self) {
        let mut next = self.draft.clone();
        next.host = self.config.host.clone();
        next.host_ip = next.host_ip.trim().to_string();
        next.sdb_path = next.sdb_path.trim().to_string();
        next.payload_path = next.payload_path.trim().to_string();
        next.sign_command = next.sign_command.trim().to_string();
        if next.api_port == 0 || next.sdb_port == 0 {
            self.toast("Ports must be greater than zero.", true);
            return;
        }
        next.telemetry_groups = Some(self.view.selected_groups.iter().cloned().collect());
        match save_config(&next) {
            Ok(()) => {
                self.config = next.clone();
                self.draft = next;
                self.view.settings_msg = Some(format!("Saved to {}", config_path().display()));
                self.toast("Settings saved", false);
            }
            Err(e) => {
                self.view.settings_msg = Some(format!("Save failed: {e}"));
                self.toast(format!("Save failed: {e}"), true);
            }
        }
    }

    fn maybe_auto(&mut self) {
        if let Some(toast) = &self.view.toast {
            if Instant::now() >= toast.until {
                self.view.toast = None;
            }
        }
        if !self.auto_scan_attempted {
            self.auto_scan_attempted = true;
            if self.store.devices.is_empty() && self.store.auto_scan_on_start {
                self.start_network_scan();
            }
        }
        if self.refreshing.is_none() && self.refresh_delay(now_unix()) == Some(Duration::ZERO) {
            self.start_refresh(false);
        }
    }

    fn refresh_delay(&self, now: u64) -> Option<Duration> {
        let interval = self.store.auto_refresh_secs;
        if interval == 0 || self.store.active_ip.as_deref()?.trim().is_empty() {
            return None;
        }
        let remaining = self.store.active_snapshot().map_or(0, |snapshot| {
            interval.saturating_sub(now.saturating_sub(snapshot.fetched_at))
        });
        Some(Duration::from_secs(remaining))
    }

    fn schedule_repaint(&self, ctx: &Context) {
        if self.busy() || self.any_network_task() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        if let Some(toast) = &self.view.toast {
            let remaining = toast.until.saturating_duration_since(Instant::now());
            ctx.request_repaint_after(
                remaining
                    .min(Duration::from_millis(500))
                    .max(Duration::from_millis(30)),
            );
            return;
        }
        if let Some(delay) = self.refresh_delay(now_unix()) {
            ctx.request_repaint_after(delay);
        }
    }

    fn render_ui(&mut self, ctx: &Context) {
        if let Some(path) = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .find_map(|f| f.path.clone())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("wgt"))
                })
        }) {
            self.view.wgt_path_input = path.display().to_string();
            self.view.page = Page::HomeApps;
            self.inspect_wgt(self.view.wgt_path_input.clone());
            self.toast(format!("Dropped widget: {}", path.display()), false);
        }
        self.maybe_auto();
        let mut actions = Vec::new();
        self.nav(ctx, &mut actions);
        CentralPanel::default()
            .frame(
                Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(30., 24.)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(self.view.page.label());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.any_network_task() {
                            ui.spinner();
                            if self.scan_running {
                                muted(ui, "Scanning");
                            } else if self.add_running {
                                muted(ui, "Connecting");
                            } else if self.refreshing.is_some() {
                                muted(ui, "Refreshing");
                            } else if let Some((_, key)) = &self.action_running {
                                muted(
                                    ui,
                                    format!(
                                        "Opening {}",
                                        manager::preset(key).map(|p| p.title).unwrap_or(key)
                                    ),
                                );
                            }
                        }
                        self.device_combo(ui, &mut actions);
                    });
                });
                ui.add_space(10.);
                match self.view.page {
                    Page::Apps | Page::Activity => match self.view.page {
                        Page::Apps => self.page_apps(ui, &mut actions),
                        Page::Activity => self.page_activity(ui, &mut actions),
                        _ => {}
                    },
                    page => {
                        ScrollArea::vertical()
                            .id_salt(("page", page.label()))
                            .auto_shrink([false, false])
                            .show(ui, |ui| match page {
                                Page::Overview => self.page_overview(ui, &mut actions),
                                Page::Devices => self.page_devices(ui, &mut actions),
                                Page::Remote => self.page_remote(ui, &mut actions),
                                Page::Probe => self.page_probe(ui, &mut actions),
                                Page::Root => self.page_root(ui, &mut actions),
                                Page::HomeApps => self.page_home(ui, &mut actions),
                                Page::Telemetry => self.page_telemetry(ui, &mut actions),
                                Page::Shell => self.page_shell(ui, &mut actions),
                                Page::Profiles => self.page_profiles(ui, &mut actions),
                                Page::Settings => self.page_settings(ui, &mut actions),
                                Page::Apps | Page::Activity => {}
                            });
                    }
                }
            });
        self.modals(ctx, &mut actions);
        self.render_toast(ctx);
        self.apply_actions(actions);
    }

    fn render_toast(&self, ctx: &Context) {
        if let Some(toast) = &self.view.toast {
            Area::new(Id::new("toast_area"))
                .anchor(Align2::RIGHT_BOTTOM, [-18., -18.])
                .show(ctx, |ui| {
                    Frame::none()
                        .fill(CARD)
                        .stroke(Stroke::new(
                            1.0_f32,
                            if toast.error { DANGER } else { MINT },
                        ))
                        .rounding(10.)
                        .inner_margin(Margin::symmetric(14., 10.))
                        .show(ui, |ui| {
                            ui.label(RichText::new(&toast.text).size(14.));
                        });
                });
        }
    }

    fn nav(&mut self, ctx: &Context, actions: &mut Vec<UiAction>) {
        let narrow = ctx.screen_rect().width() < 1000.;
        SidePanel::left("nav")
            .resizable(false)
            .exact_width(if narrow { 178. } else { 212. })
            .frame(
                Frame::none()
                    .fill(NAV)
                    .inner_margin(Margin::symmetric(14., 22.)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(30., 28.), Sense::hover());
                    let stroke = Stroke::new(2.0_f32, MINT);
                    ui.painter()
                        .rect_stroke(r.shrink2(vec2(1., 5.)), 4., stroke);
                    ui.painter().circle_filled(r.center(), 3., MINT);
                    ui.painter().line_segment(
                        [
                            r.center_bottom() - vec2(7., 0.),
                            r.center_bottom() + vec2(7., 0.),
                        ],
                        stroke,
                    );
                    ui.label(
                        RichText::new("YKTVRoot")
                            .size(if narrow { 18. } else { 21. })
                            .strong(),
                    );
                });
                ui.add_space(20.);
                ScrollArea::vertical()
                    .id_salt("nav_scroll")
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                    .show(ui, |ui| {
                        for (section_name, pages) in Page::SECTIONS {
                            ui.label(RichText::new(section_name).size(11.5).color(SOFT));
                            ui.add_space(2.);
                            for page in pages {
                                let on = *page == self.view.page;
                                let (r, response) = ui.allocate_exact_size(
                                    vec2(ui.available_width(), 35.),
                                    Sense::click(),
                                );
                                response.widget_info(|| {
                                    WidgetInfo::selected(
                                        WidgetType::SelectableLabel,
                                        true,
                                        on,
                                        page.label(),
                                    )
                                });
                                if on || response.hovered() || response.has_focus() {
                                    ui.painter()
                                        .rect_filled(r, 8., if on { TINT } else { CARD });
                                }
                                if on {
                                    ui.painter().rect_filled(
                                        Rect::from_center_size(
                                            r.left_center() + vec2(2., 0.),
                                            vec2(3., 17.),
                                        ),
                                        2.,
                                        MINT,
                                    );
                                }
                                ui.painter().text(
                                    r.left_center() + vec2(16., 0.),
                                    Align2::LEFT_CENTER,
                                    page.label(),
                                    FontId::proportional(15.),
                                    if on { MINT } else { FG },
                                );
                                if response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                                    actions.push(UiAction::SetPage(*page));
                                }
                            }
                            ui.add_space(10.);
                        }
                    });
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    muted(ui, "v0.1.0 · local only");
                    ui.label(
                        RichText::new("Device manager + TV tools")
                            .color(MINT)
                            .size(13.5),
                    );
                    ui.separator();
                });
            });
    }

    fn device_combo(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let active = self.store.active_ip.as_deref().unwrap_or_default();
        let selected_text = self
            .store
            .active_device()
            .map(|d| d.title())
            .unwrap_or_else(|| "No TV selected".to_string());
        ComboBox::from_id_salt("device_combo")
            .width(178.)
            .truncate()
            .selected_text(selected_text)
            .show_ui(ui, |ui| {
                if self.store.devices.is_empty() {
                    ui.label(RichText::new("No TVs yet").color(SOFT));
                }
                for device in &self.store.devices {
                    let suffix = match self.store.snapshots.get(&device.ip) {
                        None => " (not refreshed)",
                        Some(s) if s.online() => "",
                        Some(_) => " (offline)",
                    };
                    let label = format!("{} · {}{suffix}", device.title(), device.ip);
                    let selected = device.ip == active;
                    if ui.selectable_label(selected, label).clicked() && !selected {
                        actions.push(UiAction::SelectDevice(device.ip.clone()));
                    }
                }
            });
    }

    fn root_readiness_link(&self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        if self
            .store
            .active_device()
            .is_some_and(|device| device.ip == self.config.host.trim())
            && secondary(ui, "Check root readiness").clicked()
        {
            actions.push(UiAction::SetPage(Page::Probe));
        }
    }

    fn page_overview(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let now = now_unix();
        let Some(device) = self.store.active_device() else {
            let scanning = self.scan_running;
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                let width = (ui.available_width() * 0.42).min(420.);
                let stack = ui.available_width() < 720.;
                let left = |ui: &mut Ui, actions: &mut Vec<UiAction>| {
                    ui.label(RichText::new("DEVICE").color(MINT).size(12.));
                    ui.label(RichText::new("No TV selected").size(30.).strong());
                    muted(ui, "Scan your local network or add a TV by IP.");
                    ui.add_space(6.);
                    ui.horizontal_wrapped(|ui| {
                        if scanning {
                            ui.spinner();
                            action_enabled(ui, false, "Scanning…");
                        } else if action(ui, "Scan local network").clicked() {
                            actions.push(UiAction::ScanNetwork {
                                range: self.view.scan_range_input.clone(),
                            });
                        }
                        if secondary(ui, "Devices & IP").clicked() {
                            actions.push(UiAction::SetPage(Page::Devices));
                        }
                    });
                    if scanning {
                        muted(ui, "Looking for Samsung Tizen TVs on the local network…");
                    }
                };
                if stack {
                    left(ui, actions);
                    ui.add_space(10.);
                    let w = ui.available_width().min(420.);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - w) * 0.5);
                        display(ui, w, 0);
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width() - width - 24., width * 0.54 + 16.),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add_space((width * 0.54 - 115.).max(0.) / 2.);
                                left(ui, actions);
                            },
                        );
                        display(ui, width, 0);
                    });
                }
            });
            ui.add_space(12.);
            if !self.store.activity.is_empty() {
                section(ui, "Recent activity", "");
                for entry in self.store.activity.iter().rev().take(3) {
                    muted(
                        ui,
                        format!(
                            "{}  ·  {}  ·  {}",
                            format_clock(entry.at),
                            entry.device,
                            entry.text
                        ),
                    );
                }
            }
            return;
        };

        let snapshot = self.store.active_snapshot();
        let online = snapshot.map(|s| s.online()).unwrap_or(false);
        let device_index = self
            .store
            .devices
            .iter()
            .position(|d| d.ip == device.ip)
            .unwrap_or(0);
        let refreshing = self.refreshing.is_some();

        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let width = (ui.available_width() * 0.42).min(420.);
            let stack = ui.available_width() < 720.;
            let render_left = |ui: &mut Ui, actions: &mut Vec<UiAction>| {
                ui.horizontal_wrapped(|ui| {
                    if let Some(s) = snapshot {
                        if online {
                            chip(ui, "ONLINE", MINT);
                        } else if s.last_success.is_some() {
                            chip(ui, "OFFLINE · CACHED", WARN);
                        } else {
                            chip(ui, "OFFLINE", DANGER);
                        }
                        if let Some(when) = s.last_success {
                            muted(ui, format!("Updated {}", format_age(now, when)));
                        } else {
                            muted(
                                ui,
                                format!("Last attempt {}", format_age(now, s.fetched_at)),
                            );
                        }
                    } else {
                        muted(ui, "Not refreshed yet");
                    }
                });
                ui.add_space(4.);
                ui.label(RichText::new("DISPLAY").color(MINT).size(12.));
                ui.add(Label::new(RichText::new(device.title()).size(30.).strong()).truncate());
                let info = snapshot.and_then(|s| s.info.as_ref());
                let sub = info
                    .map(|i| {
                        format!(
                            "{}  ·  {}  ·  {}",
                            i.display_model(),
                            i.os.as_deref().unwrap_or("Unknown OS"),
                            i.resolution.as_deref().unwrap_or("—")
                        )
                    })
                    .unwrap_or_else(|| device.ip.clone());
                muted(ui, sub);
                ui.add_space(5.);
                ui.horizontal_wrapped(|ui| {
                    if refreshing {
                        ui.spinner();
                        action_enabled(ui, false, "Refreshing…");
                    } else if action(ui, "Refresh").clicked() {
                        actions.push(UiAction::RefreshActive);
                    }
                    if secondary(ui, "Apps").clicked() {
                        actions.push(UiAction::SetPage(Page::Apps));
                    }
                    if secondary(ui, "Devices").clicked() {
                        actions.push(UiAction::SetPage(Page::Devices));
                    }
                    self.root_readiness_link(ui, actions);
                });
                if let Some(err) = snapshot.and_then(|s| s.error.as_deref()) {
                    ui.add_space(4.);
                    ui.label(
                        RichText::new(format!("Offline: {}", truncate(err, 90)))
                            .color(DANGER)
                            .size(13.),
                    );
                }
            };
            if stack {
                render_left(ui, actions);
                ui.add_space(8.);
                let w = ui.available_width().min(420.);
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - w) * 0.5);
                    display(ui, w, device_index);
                });
            } else {
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        vec2(ui.available_width() - width - 24., width * 0.54 + 16.),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.add_space((width * 0.54 - 140.).max(0.) / 2.);
                            render_left(ui, actions);
                        },
                    );
                    display(ui, width, device_index);
                });
            }
        });
        ui.add_space(14.);
        section(ui, "Device information", "Read-only · Tizen device API");
        let info = snapshot.and_then(|s| s.info.as_ref());
        if let Some(info) = info {
            let facts = [
                ("Model", info.model_name.as_deref().unwrap_or_default()),
                ("Internal model", info.model.as_deref().unwrap_or_default()),
                ("Operating system", info.os.as_deref().unwrap_or_default()),
                ("Power", info.power_state.as_deref().unwrap_or_default()),
                ("Resolution", info.resolution.as_deref().unwrap_or_default()),
                ("Network", info.network_type.as_deref().unwrap_or_default()),
                ("Wi-Fi MAC", info.wifi_mac.as_deref().unwrap_or_default()),
                (
                    "Firmware",
                    info.firmware_version.as_deref().unwrap_or_default(),
                ),
                ("Device ID", info.duid.as_deref().unwrap_or_default()),
                (
                    "Developer IP",
                    info.developer_ip.as_deref().unwrap_or_default(),
                ),
                ("Device type", "Samsung SmartTV"),
                ("Address", device.ip.as_str()),
            ];
            info_grid(ui, &facts);
        } else {
            card_pad(16.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                muted(ui, "No cached device info yet. Refresh to read this TV.");
            });
        }
        ui.add_space(14.);
        section(ui, "Recent activity", "");
        if self.store.activity.is_empty() {
            muted(ui, "No activity yet.");
        } else {
            for entry in self.store.activity.iter().rev().take(4) {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [58., 22.],
                        Label::new(RichText::new(format_clock(entry.at)).size(13.).color(SOFT)),
                    );
                    ui.label(RichText::new(&entry.device).size(13.5).color(MINT));
                    ui.add(Label::new(RichText::new(&entry.text).size(13.5)).truncate());
                });
            }
            if self.store.activity.len() > 4 && ui.link("View all activity").clicked() {
                actions.push(UiAction::SetPage(Page::Activity));
            }
        }
    }

    fn page_devices(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let scanning = self.scan_running;
        let adding = self.add_running;
        let mut scan_clicked = false;
        let mut add_clicked = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "Find a TV");
            muted(ui, "Scans private local IPv4 ranges on TCP/8001 for Samsung Tizen TVs. No cloud, no TV changes.");
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.view.scan_range_input)
                        .hint_text("Range (blank = auto-detect, e.g. 192.168.1.0/24)")
                        .desired_width(360.)
                        .margin(Margin::symmetric(12., 9.)),
                );
                if scanning {
                    ui.spinner();
                    action_enabled(ui, false, "Scanning…");
                } else if action(ui, "Scan network").clicked() {
                    scan_clicked = true;
                }
            });
            ui.add_space(2.);
            tiny(ui, "Only private/local IPv4 ranges (/24 or smaller) are scanned.");
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.view.manual_ip)
                        .hint_text("TV IP address")
                        .desired_width(240.)
                        .margin(Margin::symmetric(12., 9.)),
                );
                if adding {
                    ui.spinner();
                    action_enabled(ui, false, "Connecting…");
                } else if action_enabled(
                    ui,
                    !self.view.manual_ip.trim().is_empty(),
                    "Add by IP",
                )
                .clicked()
                {
                    add_clicked = true;
                }
                tiny(ui, "Fetches device info once and saves the TV locally.");
            });
        });
        if scan_clicked {
            actions.push(UiAction::ScanNetwork {
                range: self.view.scan_range_input.clone(),
            });
        }
        if add_clicked {
            actions.push(UiAction::AddManualIp(self.view.manual_ip.clone()));
        }
        ui.add_space(10.);
        let count = self.store.devices.len();
        let active = self.store.active_ip.as_deref().unwrap_or_default();
        section(
            ui,
            "Saved TVs",
            if count == 0 {
                String::new()
            } else {
                format!("{count} saved")
            },
        );
        if count == 0 {
            card_pad(18.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                muted(
                    ui,
                    if scanning {
                        "Scanning the local network…"
                    } else {
                        "No TVs yet. Scan your network or add a TV by IP above."
                    },
                );
            });
            return;
        }
        self.root_readiness_link(ui, actions);
        let compact = self.store.compact_rows;
        let h = if compact { 42. } else { 60. };
        let available = ui.available_height().max(180.);
        let now = now_unix();
        let mut list_actions: Vec<UiAction> = Vec::new();
        ScrollArea::vertical()
            .id_salt("devices_list")
            .auto_shrink([false, false])
            .max_height(available)
            .show_rows(ui, h, count, |ui, range| {
                for index in range {
                    let device = &self.store.devices[index];
                    let snap: Option<&DeviceSnapshot> = self.store.snapshots.get(&device.ip);
                    let online = snap.map(|s| s.online()).unwrap_or(false);
                    let is_active = device.ip == active;
                    let (rect, _) =
                        ui.allocate_exact_size(vec2(ui.available_width() - 4., h), Sense::hover());
                    let p = ui.painter();
                    p.rect_filled(rect, 10., if is_active { TINT } else { CARD });
                    p.rect_stroke(
                        rect,
                        10.,
                        Stroke::new(
                            1.0_f32,
                            if is_active {
                                MINT.gamma_multiply(0.5)
                            } else {
                                EDGE
                            },
                        ),
                    );
                    let select_rect = Rect::from_center_size(
                        rect.right_center() - vec2(168., 0.),
                        vec2(92., 30.),
                    );
                    let remove_rect =
                        Rect::from_center_size(rect.right_center() - vec2(58., 0.), vec2(98., 30.));
                    let status = status_text(snap, online, now);
                    let separate_status = rect.width() > 720. && !compact;
                    let text_right = select_rect.left() - 12.;
                    let label_right = if separate_status {
                        text_right - 186.
                    } else {
                        text_right
                    };
                    let sub = if separate_status {
                        format!("{} · {}", device.ip, device.model_name)
                    } else {
                        format!("{} · {} · {}", device.ip, status, device.model_name)
                    };
                    let mut label = |left, right, offset, text: RichText| {
                        let bounds = Rect::from_min_max(
                            pos2(left, rect.center().y + offset - 9.),
                            pos2(right, rect.center().y + offset + 9.),
                        );
                        ui.new_child(
                            UiBuilder::new()
                                .max_rect(bounds)
                                .layout(Layout::left_to_right(Align::Center)),
                        )
                        .add(Label::new(text).truncate());
                    };
                    let left = rect.left() + 18.;
                    label(
                        left,
                        label_right,
                        -9.,
                        RichText::new(device.title()).size(15.5).color(FG),
                    );
                    label(
                        left,
                        label_right,
                        if compact { 9. } else { 11. },
                        RichText::new(sub).size(13.).color(SOFT),
                    );
                    if separate_status {
                        let color = if online {
                            MINT
                        } else if snap.is_some() {
                            WARN
                        } else {
                            SOFT
                        };
                        label(
                            label_right + 12.,
                            text_right,
                            0.,
                            RichText::new(status).size(13.5).color(color),
                        );
                    }
                    let mut row = ui.new_child(
                        UiBuilder::new()
                            .id_salt(("device_select", index))
                            .max_rect(select_rect)
                            .layout(Layout::centered_and_justified(Direction::TopDown)),
                    );
                    if row
                        .add_enabled(
                            !is_active,
                            Button::new(if is_active { "Selected" } else { "Select" })
                                .rounding(6.)
                                .min_size(select_rect.size()),
                        )
                        .clicked()
                    {
                        list_actions.push(UiAction::SelectDevice(device.ip.clone()));
                    }
                    let mut row = ui.new_child(
                        UiBuilder::new()
                            .id_salt(("device_remove", index))
                            .max_rect(remove_rect)
                            .layout(Layout::centered_and_justified(Direction::TopDown)),
                    );
                    if row
                        .add(
                            Button::new("Remove")
                                .rounding(6.)
                                .min_size(remove_rect.size()),
                        )
                        .clicked()
                    {
                        list_actions.push(UiAction::RemoveDevice(device.ip.clone()));
                    }
                }
            });
        actions.extend(list_actions);
    }

    fn page_apps(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        if self.store.active_ip.is_none() {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                heading(ui, "No TV selected");
                muted(ui, "Choose or add a TV on Devices to see its apps.");
                if action(ui, "Open Devices").clicked() {
                    actions.push(UiAction::SetPage(Page::Devices));
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            let width = ui.available_width() - 108.;
            ui.add(
                TextEdit::singleline(&mut self.view.app_search)
                    .hint_text("Search apps")
                    .desired_width(width)
                    .margin(Margin::symmetric(12., 9.)),
            );
            if ui
                .add_enabled(
                    !self.view.app_search.is_empty() || self.view.app_category.is_some(),
                    Button::new("Clear"),
                )
                .clicked()
            {
                self.view.app_search.clear();
                self.view.app_category = None;
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.view.app_category, None, "All apps");
            for (i, name) in APP_CATEGORIES.iter().enumerate() {
                ui.selectable_value(&mut self.view.app_category, Some(i), *name);
            }
        });
        let query = self.view.app_search.trim();
        let category = self.view.app_category;
        if !self.view.app_filter_valid
            || !self.view.app_filter_query.eq_ignore_ascii_case(query)
            || self.view.app_filter_cat != category
        {
            let query = query.to_ascii_lowercase();
            self.view.app_rows = PRESETS
                .iter()
                .enumerate()
                .filter(|(_, preset)| {
                    let cat_ok = category.is_none_or(|i| {
                        APP_CATEGORIES
                            .get(i)
                            .is_some_and(|name| preset.category.eq_ignore_ascii_case(name))
                    });
                    cat_ok
                        && (query.is_empty() || preset.title.to_ascii_lowercase().contains(&query))
                })
                .map(|(index, _)| index)
                .collect();
            self.view.app_filter_query = query;
            self.view.app_filter_cat = category;
            self.view.app_filter_valid = true;
        }
        let active_name = self
            .store
            .active_device()
            .map(|d| d.title())
            .unwrap_or_default();
        let snap = self.store.active_snapshot();
        let online = snap.map(|s| s.online()).unwrap_or(false);
        let visible_app = snap.filter(|_| online).and_then(|s| {
            PRESETS
                .iter()
                .find(|preset| s.apps.get(preset.key).is_some_and(|app| app.visible))
        });
        ui.horizontal_wrapped(|ui| {
            muted(
                ui,
                format!(
                    "{} of {} apps   ·   {}",
                    self.view.app_rows.len(),
                    PRESETS.len(),
                    active_name
                ),
            );
            if let Some(app) = visible_app {
                chip(ui, &format!("On screen: {}", app.title), MINT);
            } else if !online {
                let label = match snap {
                    Some(s) if s.last_success.is_some() => "Offline · cached",
                    Some(_) => "Offline",
                    None => "Not refreshed yet",
                };
                chip(ui, label, WARN);
            }
            if self.refreshing.is_some() {
                ui.spinner();
            }
            if let Some((_, key)) = &self.action_running {
                muted(
                    ui,
                    format!(
                        "Working: {}",
                        manager::preset(key).map(|p| p.title).unwrap_or(key)
                    ),
                );
            }
            if !online && self.refreshing.is_none() && ui.link("Refresh TV").clicked() {
                actions.push(UiAction::RefreshActive);
            }
        });
        ui.separator();
        if self.view.app_rows.is_empty() {
            muted(
                ui,
                "No matching apps. Try another search or clear the filters.",
            );
            return;
        }
        let height = if self.store.compact_rows { 42. } else { 58. };
        let compact = self.store.compact_rows;
        let action_busy = self.action_running.is_some();
        let active_key = self.action_running.as_ref().map(|(_, key)| key.as_str());
        let rows = &self.view.app_rows;
        let mut app_actions: Vec<UiAction> = Vec::new();
        ScrollArea::vertical()
            .id_salt("apps_list")
            .auto_shrink([false, false])
            .show_rows(ui, height, rows.len(), |ui, range| {
                for &index in &rows[range] {
                    let preset = &PRESETS[index];
                    let runtime = snap.and_then(|s| s.apps.get(preset.key));
                    let (status, status_color, available, running) = match runtime {
                        Some(r) if r.available => {
                            if r.visible {
                                ("On screen", MINT, true, true)
                            } else if r.running {
                                ("Running", MINT, true, true)
                            } else {
                                ("Ready", SOFT, true, false)
                            }
                        }
                        Some(r) if r.error.is_some() => ("Error", WARN, false, false),
                        Some(_) => ("Not found", SOFT, false, false),
                        None => ("Unknown", SOFT, false, false),
                    };
                    let (rect, _) = ui.allocate_exact_size(
                        vec2(ui.available_width() - 4., height),
                        Sense::hover(),
                    );
                    let p = ui.painter();
                    let highlight = online && running;
                    p.rect_filled(rect, 8., if highlight { TINT } else { CARD });
                    let pos = rect.left_center();
                    icon(
                        p,
                        Rect::from_center_size(pos + vec2(31., 0.), vec2(32., 32.)),
                        preset.category,
                    );
                    let font = FontId::proportional(15.);
                    p.text(
                        pos + vec2(64., 0.),
                        Align2::LEFT_CENTER,
                        preset.title,
                        font.clone(),
                        FG,
                    );
                    if rect.width() > 560. {
                        p.text(
                            pos + vec2(rect.width() * 0.40, 0.),
                            Align2::LEFT_CENTER,
                            preset.category,
                            font.clone(),
                            SOFT,
                        );
                    }
                    if rect.width() > 680. && !compact {
                        let version = runtime.and_then(|r| r.version.as_deref()).unwrap_or("—");
                        p.text(
                            pos + vec2(rect.width() * 0.54, 0.),
                            Align2::LEFT_CENTER,
                            version,
                            font.clone(),
                            SOFT,
                        );
                    }
                    if online && available && rect.width() > 480. {
                        p.text(
                            pos + vec2(rect.width() * 0.70, 0.),
                            Align2::LEFT_CENTER,
                            status,
                            font,
                            status_color,
                        );
                    }
                    let button_rect =
                        Rect::from_center_size(rect.right_center() - vec2(52., 0.), vec2(86., 32.));
                    let working = active_key == Some(preset.key);
                    if online && available {
                        let label = if working {
                            "Working…"
                        } else if running {
                            "Close"
                        } else {
                            "Launch"
                        };
                        let mut row = ui.new_child(
                            UiBuilder::new()
                                .id_salt(("app_action", preset.key))
                                .max_rect(button_rect)
                                .layout(Layout::centered_and_justified(Direction::TopDown)),
                        );
                        if row
                            .add_enabled(
                                !action_busy && !working,
                                Button::new(label).rounding(6.).min_size(button_rect.size()),
                            )
                            .clicked()
                        {
                            app_actions.push(UiAction::AppAction {
                                key: preset.key.to_string(),
                                close: running,
                            });
                        }
                    } else {
                        p.text(
                            button_rect.center(),
                            Align2::CENTER_CENTER,
                            if online { status } else { "—" },
                            FontId::proportional(13.5),
                            if online { status_color } else { SOFT },
                        );
                    }
                }
            });
        actions.extend(app_actions);
    }

    fn page_activity(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let count = self.store.activity.len();
        ui.horizontal_wrapped(|ui| {
            muted(
                ui,
                if count == 0 {
                    "No activity yet.".to_string()
                } else {
                    format!("{count} events · newest first")
                },
            );
            if self.view.toast.is_some() {}
        });
        if count > 0 {
            let h = if self.store.compact_rows { 32. } else { 38. };
            let entries = &self.store.activity;
            ScrollArea::vertical()
                .id_salt("activity_list")
                .auto_shrink([false, false])
                .max_height((ui.available_height() - 44.).max(140.))
                .show_rows(ui, h, count, |ui, range| {
                    for row in range {
                        let entry = &entries[count.saturating_sub(1).saturating_sub(row)];
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [62., h],
                                Label::new(
                                    RichText::new(format_clock(entry.at)).size(13.).color(SOFT),
                                ),
                            );
                            ui.add_sized(
                                [150., h],
                                Label::new(RichText::new(&entry.device).size(13.5).color(MINT))
                                    .truncate(),
                            );
                            ui.add(Label::new(RichText::new(&entry.text).size(13.5)).truncate());
                        });
                    }
                });
        }
        if !self.view.task_log.lines.is_empty() {
            ui.separator();
            let mut clear = false;
            CollapsingHeader::new(format!(
                "Task log ({} lines, this session)",
                self.view.task_log.lines.len()
            ))
            .id_salt("task_log")
            .show(ui, |ui| {
                if ui.small_button("Clear log").clicked() {
                    clear = true;
                }
                ScrollArea::vertical()
                    .id_salt("task_log_scroll")
                    .max_height((ui.available_height() - 40.).max(120.))
                    .show(ui, |ui| self.view.task_log.show(ui));
            });
            if clear {
                actions.push(UiAction::ClearTaskLog);
            }
        }
    }

    fn page_probe(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let has_target = !self.config.host.trim().is_empty();
        let probe = self.probe_for_target();
        let sdb_port = self.config.sdb_port;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Readiness");
                if let Some(p) = probe {
                    chip(ui, if p.ready_to_exploit { "READY" } else { "BLOCKED" }, if p.ready_to_exploit { MINT } else { DANGER });
                    if let Some(s) = p.profile_status {
                        let col = match s {
                            ProfileStatus::Verified => MINT,
                            ProfileStatus::Compatible => Color32::from_rgb(128, 185, 254),
                            ProfileStatus::Experimental => WARN,
                        };
                        chip(ui, s.label(), col);
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.busy() {
                        ui.spinner();
                    } else if action_enabled(ui, has_target, "Run probe").clicked() {
                        actions.push(UiAction::Probe);
                    }
                });
            });
            if let Some(err) = &self.probe_error {
                ui.label(RichText::new(err).color(DANGER).size(13.5));
            }
            if let Some(p) = probe {
                if p.ready_to_exploit {
                    if !self.busy() && secondary(ui, "Open Root").clicked() {
                        actions.push(UiAction::SetPage(Page::Root));
                    }
                } else if p.ports.iter().any(|port| port.port == sdb_port && !port.open) {
                    muted(
                        ui,
                        format!("SDB developer port {sdb_port} is closed. Turn on the TV and check Developer Mode and Host PC IP. Fully restart the TV, then run Probe again."),
                    );
                } else {
                    muted(ui, "Review the checks below, then run Probe again.");
                }
                muted(ui, format!("{} · host callback {}", p.target, p.host_ip));
                ui.add_space(4.);
                let facts = [
                    ("Profile", p.profile_name.clone().unwrap_or_else(|| "none".into())),
                    ("Reason", p.profile_reason.clone()),
                    ("SDB", p.sdb_path.clone().unwrap_or_else(|| "not found".into())),
                    ("SDB state", p.sdb_state.clone().unwrap_or_else(|| "not checked".into())),
                    ("Payload", p.payload_source.clone()),
                    ("Payload SHA-256", p.payload_sha256.clone()),
                ];
                info_grid(ui, &facts);
            } else if !has_target {
                muted(ui, "Select a TV before running Probe.");
                if secondary(ui, "Open Devices").clicked() {
                    actions.push(UiAction::SetPage(Page::Devices));
                }
            } else if !self.busy() {
                muted(ui, "Run a read-only probe to check the device API, ports, developer gate, SDB, profile and root methods.");
            }
        });
        if let Some(p) = probe {
            ui.add_space(12.);
            section(ui, "Checks", "");
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                for c in &p.checks {
                    ui.horizontal_wrapped(|ui| {
                        let col = match c.status {
                            CheckStatus::Pass => MINT,
                            CheckStatus::Warn => WARN,
                            CheckStatus::Fail => DANGER,
                            CheckStatus::Info => Color32::from_rgb(128, 185, 254),
                        };
                        let label = match c.status {
                            CheckStatus::Pass => "PASS",
                            CheckStatus::Warn => "WARN",
                            CheckStatus::Fail => "FAIL",
                            CheckStatus::Info => "INFO",
                        };
                        chip(ui, label, col);
                        ui.label(RichText::new(&c.title).size(13.5));
                    });
                    tiny(ui, &c.detail);
                    ui.add_space(3.);
                }
            });
            ui.add_space(12.);
            section(ui, "Root methods", "tried in order");
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if p.methods.is_empty() {
                    muted(ui, "No root methods matched this TV.");
                }
                for (i, m) in p.methods.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        let col = match m.profile_status {
                            ProfileStatus::Verified => MINT,
                            ProfileStatus::Compatible => Color32::from_rgb(128, 185, 254),
                            ProfileStatus::Experimental => WARN,
                        };
                        chip(ui, &format!("#{} {}@{}", i + 1, m.id, m.runtime), col);
                        ui.label(
                            RichText::new(format!("{} · priority {}", m.profile_id, m.priority))
                                .size(13.)
                                .color(SOFT),
                        );
                    });
                }
            });
            ui.add_space(12.);
            section(ui, "Device & network", "");
            if let Some(d) = &p.device {
                let facts = [
                    ("Name", d.name.clone().unwrap_or_default()),
                    ("Model", d.model_name.clone().unwrap_or_default()),
                    ("Internal model", d.model.clone().unwrap_or_default()),
                    ("OS", d.os.clone().unwrap_or_default()),
                    ("Power", d.power_state.clone().unwrap_or_default()),
                    (
                        "Developer mode",
                        d.developer_mode.clone().unwrap_or_default(),
                    ),
                    ("Developer IP", d.developer_ip.clone().unwrap_or_default()),
                    ("Wi-Fi MAC", d.wifi_mac.clone().unwrap_or_default()),
                ];
                info_grid(ui, &facts);
            }
            ui.add_space(8.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    for port in &p.ports {
                        if port.open {
                            chip(ui, &format!("{} {}", port.port, port.service), MINT);
                        }
                    }
                });
                let closed: Vec<String> = p
                    .ports
                    .iter()
                    .filter(|x| !x.open)
                    .map(|x| x.port.to_string())
                    .collect();
                if !closed.is_empty() {
                    tiny(ui, format!("Closed: {}", closed.join(", ")));
                }
            });
        }
    }

    fn page_root(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let probe = self.probe_for_target();
        let ready = probe.is_some_and(|p| p.ready_to_exploit);
        let mut run = false;
        let mut open_shell = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Root access");
                if self.root_verified() {
                    chip(ui, "UID 0 VERIFIED", MINT);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.busy() {
                        ui.spinner();
                    } else if action_enabled(ui, ready, "Obtain root").clicked() {
                        run = true;
                    }
                });
            });
            if let Some(p) = probe.filter(|p| p.ready_to_exploit) {
                let methods = p
                    .methods
                    .iter()
                    .map(|m| format!("{}@{}", m.id, m.runtime))
                    .collect::<Vec<_>>()
                    .join(" → ");
                muted(ui, format!("Method plan: {methods}"));
            } else {
                muted(ui, "Check root readiness on Probe before requesting root.");
                if secondary(ui, "Open Probe").clicked() {
                    actions.push(UiAction::SetPage(Page::Probe));
                }
            }
            tiny(
                ui,
                "Root is volatile; each command re-acquires uid=0 and removes staging files.",
            );
            if ready && self.root_verified() && self.root_error.is_none() && !self.busy() {
                ui.add_space(6.);
                muted(
                    ui,
                    "In Tracking, scan TV state and choose Dry-run. In Software, scan Home & Apps, select packages, and choose Preview removal.",
                );
                ui.horizontal_wrapped(|ui| {
                    for (label, page) in [("Open Tracking", Page::Telemetry), ("Open Software", Page::HomeApps)] {
                        if secondary(ui, label).clicked() {
                            actions.push(UiAction::SetPage(page));
                        }
                    }
                });
            }
        });
        if run {
            actions.push(UiAction::Exploit);
        }
        if let Some(err) = &self.root_error {
            ui.add_space(10.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Last attempt failed").strong().color(DANGER));
                ui.label(RichText::new(err).size(12.5).color(SOFT));
            });
        }
        if let Some(proof) = self.root_proof_for_target() {
            ui.add_space(12.);
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    heading(ui, "Root proof");
                    chip(
                        ui,
                        if proof.authenticated_root {
                            "UID 0"
                        } else {
                            "NOT VERIFIED"
                        },
                        if proof.authenticated_root {
                            MINT
                        } else {
                            DANGER
                        },
                    );
                    chip(
                        ui,
                        if proof.cleanup.all_absent() {
                            "STAGING CLEAN"
                        } else {
                            "CLEANUP CHECK"
                        },
                        if proof.cleanup.all_absent() {
                            MINT
                        } else {
                            WARN
                        },
                    );
                });
                let facts = [
                    (
                        "Method",
                        if proof.method.is_empty() {
                            "archive-root".into()
                        } else {
                            proof.method.clone()
                        },
                    ),
                    ("Package", proof.package.clone()),
                    ("Launch time", format!("{:.2}s", proof.launch_seconds)),
                    ("SMACK", proof.smack.clone().unwrap_or_else(|| "—".into())),
                ];
                info_grid(ui, &facts);
                ui.add_space(6.);
                ui.label(RichText::new("Output").size(13.5).color(SOFT));
                Frame::none()
                    .fill(BG)
                    .stroke(Stroke::new(1.0_f32, EDGE))
                    .rounding(8.)
                    .inner_margin(10.)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ScrollArea::vertical()
                            .id_salt("root_output")
                            .max_height(170.)
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(&proof.command_output).monospace().size(12.5),
                                );
                            });
                    });
                CollapsingHeader::new("Raw preamble & cleanup")
                    .id_salt("root_raw")
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(&proof.raw_output)
                                .monospace()
                                .size(12.)
                                .color(SOFT),
                        );
                    });
                if secondary(ui, "Open shell").clicked() {
                    open_shell = true;
                }
            });
        }
        if open_shell {
            actions.push(UiAction::SetPage(Page::Shell));
        }
    }

    fn page_remote(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let can_send = !self.busy() && self.root_verified();
        let can_wake = !self.busy()
            && self
                .store
                .active_snapshot()
                .and_then(|snapshot| snapshot.info.as_ref())
                .and_then(|info| info.wifi_mac.as_deref())
                .is_some();
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Unpaired TV remote");
                chip(ui, "ROOT KEY INJECTION", MINT);
            });
            muted(ui, "Uses the TV window manager's key method through temporary root. No pairing prompt. Each press waits for a fresh root run and staging cleanup.");
            if !self.root_verified() {
                ui.add_space(5.);
                if secondary(ui, "Open Root setup").clicked() {
                    actions.push(UiAction::SetPage(Page::Root));
                }
            }
            ui.add_space(8.);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(can_wake, Button::new("Wake TV")).clicked() {
                    actions.push(UiAction::RemoteWake);
                }
                if ui.add_enabled(can_send, Button::new("Power off")).clicked() {
                    actions.push(UiAction::RemoteKey("power_off".into()));
                }
                if !can_wake {
                    tiny(ui, "Refresh once while the TV is on to save its Wi-Fi MAC for Wake.");
                }
            });
        });
        ui.add_space(10.);
        for (title, rows) in [
            (
                "Navigation",
                &[
                    &["home", "menu", "info", "source"][..],
                    &["up"][..],
                    &["left", "select", "right"][..],
                    &["down"][..],
                    &["back"][..],
                ][..],
            ),
            ("Sound", &[&["volume_down", "mute", "volume_up"][..]][..]),
            (
                "Playback",
                &[
                    &["rewind", "play", "pause", "fast_forward"][..],
                    &["previous", "stop", "next"][..],
                ][..],
            ),
        ] {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                heading(ui, title);
                for row in rows {
                    ui.horizontal_wrapped(|ui| {
                        for id in *row {
                            let key = remote::key_by_id(id).expect("remote button has a known key");
                            if ui
                                .add_enabled(
                                    can_send,
                                    Button::new(key.label).min_size(vec2(88., 38.)),
                                )
                                .clicked()
                            {
                                actions.push(UiAction::RemoteKey((*id).to_string()));
                            }
                        }
                    });
                }
            });
            ui.add_space(10.);
        }
        if let Some(error) = &self.remote_error {
            ui.label(RichText::new(error).color(DANGER).size(13.));
        }
        if let Some(key) = &self.remote_result {
            ui.horizontal_wrapped(|ui| {
                chip(
                    ui,
                    if key.accepted {
                        "KEY ACCEPTED"
                    } else {
                        "KEY REJECTED"
                    },
                    if key.accepted { MINT } else { DANGER },
                );
                chip(
                    ui,
                    if key.cleanup_ok {
                        "STAGING CLEAN"
                    } else {
                        "CLEANUP CHECK"
                    },
                    if key.cleanup_ok { MINT } else { WARN },
                );
            });
            CollapsingHeader::new("Last key output")
                .id_salt("remote_last_key")
                .show(ui, |ui| {
                    ui.label(RichText::new(&key.raw_output).monospace().size(12.));
                });
        }
    }

    fn page_home(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let sign_template = self.active_sign_template();
        let signer_label = sign_template.clone().unwrap_or_else(|| {
            if !home::signer_cert_ready() {
                "Bundled signer ready · TV cert bundle missing (Settings)".to_string()
            } else {
                "Bundled signer ready · Node.js not found (Settings)".to_string()
            }
        });
        let wgt_info = self.view.wgt_info.clone();
        let mut scan_home = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Custom widget");
                chip(ui, "WGT", MINT);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.busy() {
                        ui.spinner();
                    } else if action_enabled(ui, self.root_verified(), "Scan Home & Apps").clicked()
                    {
                        scan_home = true;
                    }
                });
            });
            muted(
                ui,
                "Drop a signed YKTV .wgt here, or enter its path. Inspect, install, then choose YKTV as Home.",
            );
            ui.add_space(4.);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.view.wgt_path_input)
                        .hint_text("Path to .wgt (or drop a file on the window)")
                        .desired_width(480.)
                        .margin(Margin::symmetric(12., 9.)),
                );
                if secondary(ui, "Inspect").clicked() {
                    let path = self.view.wgt_path_input.clone();
                    actions.push(UiAction::InspectWgt(path));
                }
                let can_sign = !self.busy()
                    && sign_template.is_some()
                    && !self.view.wgt_path_input.trim().is_empty();
                if ui.add_enabled(can_sign, Button::new("Sign copy")).clicked() {
                    actions.push(UiAction::SignWgt);
                }
            });
            tiny(ui, format!("Signer: {signer_label}"));
            if let Some(err) = &self.view.wgt_error {
                ui.label(RichText::new(err).color(DANGER).size(13.));
            }
            if let Some(info) = &wgt_info {
                ui.add_space(6.);
                tile().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(info.display_name()).strong().size(15.5));
                        chip(
                            ui,
                            if info.signed { "SIGNED" } else { "UNSIGNED" },
                            if info.signed { MINT } else { WARN },
                        );
                        if info.error.is_some() {
                            chip(ui, "INVALID", DANGER);
                        }
                        if info.author_cert_expired == Some(true) {
                            chip(ui, "AUTHOR CERT EXPIRED", WARN);
                        }
                    });
                    let facts = [
                        ("Package", info.package_id.clone().unwrap_or_default()),
                        ("Application", info.app_id.clone().unwrap_or_default()),
                        ("Version", info.version.clone().unwrap_or_default()),
                        ("Size", format!("{} bytes", info.size_bytes)),
                        ("SHA-256", info.sha256.clone()),
                        (
                            "Library",
                            if info.entry_count == 0 {
                                "—".into()
                            } else {
                                format!("{} files", info.entry_count)
                            },
                        ),
                    ];
                    info_grid(ui, &facts);
                    ui.add_space(4.);
                    let can_install = !self.busy() && self.root_verified() && info.error.is_none();
                    if action_enabled(ui, can_install, "Install on TV…").clicked() {
                        self.view.home_modal = HomeModal::Install(info.clone());
                    }
                });
            }
        });
        if scan_home {
            actions.push(UiAction::HomeScan);
        }
        if self.probe.is_none() {
            tiny(
                ui,
                "Tip: run Probe and Root first for install and Home changes.",
            );
        }
        if let Some(err) = &self.install_error {
            ui.add_space(8.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!("Install failed: {err}"))
                        .color(DANGER)
                        .size(13.),
                );
            });
        }
        if let Some(res) = &self.install_result {
            ui.add_space(8.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Last install").strong().size(15.));
                    chip(
                        ui,
                        if res.verified {
                            "INSTALLED & VERIFIED"
                        } else if res.installed {
                            "INSTALLED"
                        } else {
                            "NOT INSTALLED"
                        },
                        if res.verified {
                            MINT
                        } else if res.installed {
                            WARN
                        } else {
                            DANGER
                        },
                    );
                    chip(
                        ui,
                        if res.cleanup_ok {
                            "STAGING CLEAN"
                        } else {
                            "CLEANUP CHECK"
                        },
                        if res.cleanup_ok { MINT } else { WARN },
                    );
                });
                muted(
                    ui,
                    format!(
                        "{} · {} · pkgcmd rc {:?}",
                        res.package_id, res.app_id, res.pkgcmd_rc
                    ),
                );
                CollapsingHeader::new("Raw install output")
                    .id_salt("install_raw")
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(&res.raw_output)
                                .monospace()
                                .size(12.)
                                .color(SOFT),
                        );
                    });
            });
        }
        ui.add_space(12.);
        let home_state = self.home_state.clone();
        if let Some(state) = home_state {
            let mut set_home = None;
            let mut restore_prev = None;
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    heading(ui, "Home & startup");
                    chip(
                        ui,
                        if state.root_verified {
                            "ROOT VERIFIED"
                        } else {
                            "ROOT NOT VERIFIED"
                        },
                        if state.root_verified { MINT } else { DANGER },
                    );
                    chip(
                        ui,
                        if state.cleanup_ok {
                            "STAGING CLEAN"
                        } else {
                            "CLEANUP CHECK"
                        },
                        if state.cleanup_ok { MINT } else { WARN },
                    );
                });
                let facts = [
                    ("Native Home", state.home_op.clone().unwrap_or_default()),
                    (
                        "Current app",
                        state
                            .current_home_app()
                            .map(|a| a.name.clone())
                            .unwrap_or_default(),
                    ),
                    (
                        "Home system",
                        state.home_appid_system.clone().unwrap_or_default(),
                    ),
                    (
                        "Home user",
                        state.home_appid_user.clone().unwrap_or_default(),
                    ),
                    (
                        "Startup system",
                        state.startup_appid_system.clone().unwrap_or_default(),
                    ),
                    (
                        "Startup user",
                        state.startup_appid_user.clone().unwrap_or_default(),
                    ),
                    (
                        "Boot backup",
                        state.booting_appid_backup.clone().unwrap_or_default(),
                    ),
                    (
                        "Foreground",
                        state.foreground_appid.clone().unwrap_or_default(),
                    ),
                ];
                info_grid(ui, &facts);
                ui.add_space(6.);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.view.home_target_input)
                            .hint_text("Application id (e.g. CoastLnchr.Coast)")
                            .desired_width(360.)
                            .font(FontId::monospace(13.))
                            .margin(Margin::symmetric(12., 9.)),
                    );
                    ui.checkbox(&mut self.view.set_startup, "Also set startup");
                });
                let target = self.view.home_target_input.trim().to_string();
                let valid = home::valid_app_id(&target);
                let installed = state.apps.iter().any(|a| a.app_id == target);
                ui.horizontal_wrapped(|ui| {
                    let can_set = !self.busy() && self.root_verified() && valid && installed;
                    if action_enabled(ui, can_set, "Set Home…").clicked() {
                        set_home = Some((target.clone(), self.view.set_startup));
                    }
                    if secondary(ui, "Stock Home").clicked() {
                        self.view.home_target_input = STOCK_HOME_APP.to_string();
                    }
                    if state.apps.iter().any(|app| app.app_id == YKTV_HOME_APP)
                        && action_enabled(
                            ui,
                            !self.busy() && self.root_verified(),
                            "Make YKTV Home…",
                        )
                        .clicked()
                    {
                        set_home = Some((YKTV_HOME_APP.to_string(), true));
                    }
                    if let Some(prev) = self.view.home_previous_op.clone() {
                        if prev != state.current_home()
                            && ui
                                .add_enabled(
                                    !self.busy() && self.root_verified(),
                                    Button::new(format!("Restore previous ({prev})")),
                                )
                                .clicked()
                        {
                            restore_prev = Some((prev, self.view.set_startup));
                        }
                    }
                    if !valid && !target.is_empty() {
                        tiny(ui, "Invalid application id");
                    } else if valid && !installed {
                        tiny(ui, "Not in the launchable app list");
                    }
                });
                if let Some(err) = &self.home_action_error {
                    ui.label(RichText::new(err).color(DANGER).size(12.5));
                }
            });
            if let Some((target, startup)) = set_home.or(restore_prev) {
                self.view.home_modal = HomeModal::SetHome { target, startup };
            }
            if let Some(res) = &self.home_set_result {
                ui.add_space(8.);
                card_pad(14.).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Last Home change").strong().size(15.));
                        chip(
                            ui,
                            if res.success {
                                "HOME VERIFIED"
                            } else {
                                "NOT VERIFIED"
                            },
                            if res.success { MINT } else { DANGER },
                        );
                        chip(
                            ui,
                            if res.cleanup_ok {
                                "STAGING CLEAN"
                            } else {
                                "CLEANUP CHECK"
                            },
                            if res.cleanup_ok { MINT } else { WARN },
                        );
                    });
                    muted(
                        ui,
                        format!(
                            "{} → {}",
                            res.home_op_before.as_deref().unwrap_or("—"),
                            res.home_op_after.as_deref().unwrap_or("—")
                        ),
                    );
                });
            }
            ui.add_space(12.);
            let wgts = state.wgt_packages();
            let scan_key = state.scanned_at.clone();
            let query = self.view.home_app_filter.trim().to_ascii_lowercase();
            if !self.view.home_app_filter_valid
                || self.view.home_app_filter_query != query
                || self.view.home_app_filter_scan != scan_key
            {
                self.view.home_app_rows = state
                    .apps
                    .iter()
                    .enumerate()
                    .filter(|(_, app)| {
                        query.is_empty()
                            || app.name.to_ascii_lowercase().contains(&query)
                            || app.app_id.to_ascii_lowercase().contains(&query)
                    })
                    .map(|(index, _)| index)
                    .collect();
                self.view.home_app_filter_query = query;
                self.view.home_app_filter_scan = scan_key;
                self.view.home_app_filter_valid = true;
            }
            let mut launch_actions: Vec<UiAction> = Vec::new();
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    heading(ui, "Installed apps");
                    chip(ui, &format!("{} widgets", wgts.len()), MINT);
                    chip(ui, &format!("{} launchable", state.apps.len()), SOFT);
                });
                if !wgts.is_empty() {
                    for pkg in wgts.iter().take(8) {
                        let app_ids: Vec<String> = state
                            .apps
                            .iter()
                            .filter(|a| a.app_id.starts_with(&format!("{}.", pkg.id)))
                            .map(|a| a.app_id.clone())
                            .collect();
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(if pkg.name.is_empty() {
                                    &pkg.id
                                } else {
                                    &pkg.name
                                })
                                .size(13.5)
                                .strong(),
                            );
                            tiny(ui, format!("{} · v{}", pkg.id, pkg.version));
                            for app_id in app_ids.iter().take(2) {
                                if ui.small_button("Use").clicked() {
                                    self.view.home_target_input = app_id.clone();
                                }
                                if ui
                                    .add_enabled(
                                        !self.busy() && self.root_verified(),
                                        Button::new("Launch").small(),
                                    )
                                    .clicked()
                                {
                                    launch_actions.push(UiAction::HomeLaunch {
                                        app_id: app_id.clone(),
                                    });
                                }
                            }
                        });
                    }
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.view.home_app_filter)
                            .hint_text("Filter apps by name or id")
                            .desired_width(280.)
                            .margin(Margin::symmetric(12., 9.)),
                    );
                    tiny(
                        ui,
                        format!(
                            "{} of {} apps",
                            self.view.home_app_rows.len(),
                            state.apps.len()
                        ),
                    );
                });
                let compact = self.store.compact_rows;
                let h = if compact { 36. } else { 46. };
                let rows = self.view.home_app_rows.clone();
                ScrollArea::vertical()
                    .id_salt("home_apps_list")
                    .auto_shrink([false, false])
                    .max_height(300.)
                    .show_rows(ui, h, rows.len().min(300), |ui, range| {
                        for &index in &rows[range] {
                            let app = &state.apps[index];
                            ui.horizontal(|ui| {
                                ui.add(Label::new(RichText::new(&app.name).size(13.5)).truncate());
                                ui.label(
                                    RichText::new(&app.app_id).monospace().size(12.).color(SOFT),
                                );
                                if ui.small_button("Use").clicked() {
                                    self.view.home_target_input = app.app_id.clone();
                                }
                                if ui
                                    .add_enabled(
                                        !self.busy() && self.root_verified(),
                                        Button::new("Launch").small(),
                                    )
                                    .clicked()
                                {
                                    launch_actions.push(UiAction::HomeLaunch {
                                        app_id: app.app_id.clone(),
                                    });
                                }
                            });
                        }
                    });
                if rows.len() > 300 {
                    tiny(
                        ui,
                        format!(
                            "Showing first 300 of {} matches; narrow the filter.",
                            rows.len()
                        ),
                    );
                }
                if let Some(res) = &self.launch_result {
                    ui.add_space(4.);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Last launch").strong().size(13.5));
                        chip(ui, &res.app_id, MINT);
                        tiny(
                            ui,
                            format!(
                                "rc {:?} · foreground {}",
                                res.launch_rc,
                                res.foreground_appid.as_deref().unwrap_or("?")
                            ),
                        );
                    });
                }
            });
            actions.extend(launch_actions);
            ui.add_space(12.);
            let removable: Vec<_> = state
                .packages
                .iter()
                .filter(|pkg| matches!(pkg.kind.as_str(), "wgt" | "tpk" | "rpk"))
                .filter(|pkg| {
                    let query = self.view.package_filter.trim().to_ascii_lowercase();
                    query.is_empty()
                        || pkg.id.to_ascii_lowercase().contains(&query)
                        || pkg.name.to_ascii_lowercase().contains(&query)
                })
                .collect();
            let selected: Vec<String> = self.view.selected_packages.iter().cloned().collect();
            let preview_ready = self.removal_report.as_ref().is_some_and(|report| {
                report.dry_run
                    && report
                        .entries
                        .iter()
                        .map(|entry| &entry.id)
                        .eq(selected.iter())
                    && report
                        .entries
                        .iter()
                        .any(|entry| entry.status == RemovalStatus::WouldRemove)
            });
            let can_preview = !self.busy() && self.root_verified() && !selected.is_empty();
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    heading(ui, "Remove installed software");
                    chip(ui, &format!("{} selected", selected.len()), SOFT);
                });
                muted(ui, "Select packages, preview the TV's removable flags, then remove only those it allows. Current Home, startup and core controls are locked.");
                ui.add_space(5.);
                ui.add(TextEdit::singleline(&mut self.view.package_filter)
                    .hint_text("Filter packages by name or ID")
                    .desired_width(320.));
                ScrollArea::vertical()
                    .id_salt("software_packages")
                    .max_height(280.)
                    .show(ui, |ui| {
                        for pkg in &removable {
                            let blocked = home::package_removal_block(&state, pkg);
                            let mut checked = self.view.selected_packages.contains(&pkg.id);
                            ui.horizontal_wrapped(|ui| {
                                if ui.add_enabled(blocked.is_none(), Checkbox::new(&mut checked, "")).changed() {
                                    if checked {
                                        self.view.selected_packages.insert(pkg.id.clone());
                                    } else {
                                        self.view.selected_packages.remove(&pkg.id);
                                    }
                                }
                                ui.label(RichText::new(if pkg.name.is_empty() { &pkg.id } else { &pkg.name }).strong());
                                tiny(ui, format!("{} · {}", pkg.id, pkg.kind));
                                if let Some(reason) = blocked {
                                    chip(ui, reason, WARN);
                                }
                            });
                        }
                    });
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(can_preview, Button::new("Preview removal")).clicked() {
                        actions.push(UiAction::RemovePackages { ids: selected.clone(), dry_run: true });
                    }
                    if action_enabled(ui, preview_ready && !self.busy(), "Remove previewed…").clicked() {
                        self.view.home_modal = HomeModal::Remove(selected.clone());
                    }
                    if ui.small_button("Clear selection").clicked() {
                        self.view.selected_packages.clear();
                    }
                });
                if let Some(error) = &self.removal_error {
                    ui.label(RichText::new(error).color(DANGER));
                }
                if let Some(report) = &self.removal_report {
                    ui.separator();
                    ui.label(RichText::new(if report.dry_run { "Removal preview" } else { "Removal result" }).strong());
                    for entry in &report.entries {
                        let (status, color) = match entry.status {
                            RemovalStatus::WouldRemove => ("eligible", WARN),
                            RemovalStatus::Removed => ("removed", MINT),
                            RemovalStatus::Skipped => ("skipped", SOFT),
                            RemovalStatus::Failed => ("failed", DANGER),
                        };
                        ui.horizontal_wrapped(|ui| {
                            chip(ui, status, color);
                            ui.label(&entry.id);
                            tiny(ui, &entry.detail);
                        });
                    }
                }
            });
        } else {
            card_pad(18.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if let Some(err) = &self.home_error {
                    ui.label(RichText::new(format!("Home scan failed: {err}")).color(DANGER).size(13.));
                } else {
                    muted(ui, "Run Root first, then Scan Home & Apps to read or change this TV's Home and launchable apps.");
                }
            });
        }
    }

    fn page_telemetry(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let can_scan = !self.busy() && self.root_verified();
        let can_apply = !self.busy() && self.root_verified() && self.scan.is_some();
        let mut scan_clicked = false;
        let mut dry_clicked = false;
        let mut apply_clicked = false;
        let mut undo_clicked = false;
        ui.horizontal_wrapped(|ui| {
            if self.busy() {
                ui.spinner();
            } else {
                if action_enabled(ui, can_scan, "Scan TV state").clicked() {
                    scan_clicked = true;
                }
                if ui.add_enabled(can_apply, Button::new("Dry-run")).clicked() {
                    dry_clicked = true;
                }
                if ui
                    .add_enabled(can_apply, Button::new("Apply…").fill(EDGE))
                    .clicked()
                {
                    apply_clicked = true;
                }
                if ui
                    .add_enabled(
                        !self.busy() && self.view.latest_undo.is_some(),
                        Button::new("Restore undo…"),
                    )
                    .clicked()
                {
                    undo_clicked = true;
                }
            }
            if !self.root_verified() {
                chip(ui, "Root required", WARN);
            } else if let Some((path, content)) = &self.view.latest_undo {
                tiny(
                    ui,
                    format!(
                        "Undo: {} · {} lines",
                        path.display(),
                        content.lines().count()
                    ),
                );
            }
        });
        if scan_clicked {
            actions.push(UiAction::TelemetryScan);
        }
        if dry_clicked {
            actions.push(UiAction::TelemetryDryRun);
        }
        if apply_clicked {
            self.view.confirm_apply = true;
        }
        if undo_clicked {
            self.view.undo_pending = self.view.latest_undo.clone();
        }
        if let Some(err) = &self.telemetry_error {
            ui.add_space(6.);
            ui.label(RichText::new(err).color(DANGER).size(13.));
        }
        if let Some(s) = self.scan.clone() {
            ui.add_space(8.);
            let markers = s.markers.values().filter(|v| **v).count();
            let masked = s.units.iter().filter(|u| u.masked).count();
            let flags = s.flags.values().filter(|v| **v).count();
            let facts = [
                (
                    "Disabled app rows",
                    format!("{}/{}", s.disabled_count, s.total_apps),
                ),
                (
                    "Persistent sentinels",
                    format!("{}/{}", markers, s.markers.len()),
                ),
                (
                    "Session unit masks",
                    format!("{}/{}", masked, s.units.len()),
                ),
                ("TV Plus flags left", flags.to_string()),
            ];
            info_grid(ui, &facts);
            ui.add_space(2.);
            tiny(
                ui,
                format!(
                    "Scanned {} · {} packages · {} systemd units checked",
                    s.scanned_at,
                    s.packages.len(),
                    s.units.len()
                ),
            );
        } else {
            ui.add_space(8.);
            card_pad(16.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                muted(ui, if self.root_verified() {
                    "Scan the TV once to preview reversible telemetry cleanup."
                } else {
                    "Obtain root on the Root page first. Telemetry scan and cleanup run as uid=0."
                });
            });
        }
        ui.add_space(12.);
        section(ui, "Cleanup groups", "disable-only · never uninstalls");
        let groups = all_groups();
        let scan_for_counts = self.scan.clone();
        let selected_list: Vec<String> = self.view.selected_groups.iter().cloned().collect();
        ui.columns(2, |cols| {
            for (i, g) in groups.iter().enumerate() {
                let col = &mut cols[i % 2];
                let checked = self.view.selected_groups.contains(g.id);
                card_pad(14.).show(col, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let mut value = checked;
                        if ui.checkbox(&mut value, "").changed() {
                            if value {
                                self.view.selected_groups.insert(g.id.to_string());
                            } else {
                                self.view.selected_groups.remove(g.id);
                            }
                        }
                        ui.label(RichText::new(g.name).size(14.5).strong());
                        if let Some(scan) = &scan_for_counts {
                            let count = group_match_count(scan, &selected_list, g.id);
                            let (label, color) = match g.kind {
                                GroupKind::AppPatterns => (format!("{count} app IDs"), SOFT),
                                GroupKind::Markers => (format!("{} present", count), MINT),
                                GroupKind::ServiceMasks => (format!("{count} units"), SOFT),
                                GroupKind::AutorunFlags => (
                                    format!("{} present", count),
                                    if count > 0 { WARN } else { MINT },
                                ),
                            };
                            chip(ui, &label, color);
                        }
                    });
                    tiny(ui, g.tagline);
                    if let Some(caution) = g.caution {
                        ui.label(RichText::new(caution).size(12.5).color(WARN));
                    }
                });
                col.add_space(8.);
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.small_button("Safe defaults").clicked() {
                self.view.selected_groups = default_group_ids().into_iter().collect();
            }
            if ui.small_button("Select all").clicked() {
                self.view.selected_groups = all_group_ids().into_iter().collect();
            }
            if ui.small_button("Clear").clicked() {
                self.view.selected_groups.clear();
            }
            tiny(ui, "Defaults: ads, analytics, core sentinels & core masks. SmartThings, voice, gaming, promos, TV Plus and misc are opt-in.");
        });
        if let Some(scan) = &self.scan {
            let plan = plan_for_scan(scan, &selected_list);
            ui.add_space(8.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Selected plan").size(15.).strong());
                    chip(ui, &format!("{} packages", plan.packages.len()), MINT);
                    chip(ui, &format!("{} app IDs", plan.apps.len()), MINT);
                    chip(ui, &format!("{} sentinels", plan.markers.len()), SOFT);
                    chip(ui, &format!("{} unit masks", plan.masks.len()), SOFT);
                    if !plan.flags.is_empty() {
                        chip(ui, &format!("{} flags", plan.flags.len()), WARN);
                    }
                });
                CollapsingHeader::new(format!("Preview matched app IDs ({})", plan.apps.len()))
                    .id_salt("telemetry_preview")
                    .show(ui, |ui| {
                        ScrollArea::vertical()
                            .id_salt("telemetry_preview_scroll")
                            .max_height(180.)
                            .show(ui, |ui| {
                                for app in &plan.apps {
                                    let already = scan
                                        .apps
                                        .iter()
                                        .find(|r| &r.app_id == app)
                                        .map(|r| r.disabled)
                                        .unwrap_or(false);
                                    ui.horizontal(|ui| {
                                        chip(
                                            ui,
                                            if already { "off" } else { "disable" },
                                            if already { MINT } else { WARN },
                                        );
                                        ui.label(RichText::new(app).monospace().size(12.));
                                    });
                                }
                            });
                    });
            });
        }
        if let Some(res) = &self.telemetry_result {
            ui.add_space(10.);
            card_pad(14.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(if res.dry_run {
                            "Dry-run result"
                        } else {
                            "Cleanup result"
                        })
                        .size(15.)
                        .strong(),
                    );
                    chip(
                        ui,
                        if res.root_authenticated {
                            "ROOT VERIFIED"
                        } else {
                            "ROOT NOT VERIFIED"
                        },
                        if res.root_authenticated { MINT } else { DANGER },
                    );
                    chip(
                        ui,
                        if res.cleanup_ok {
                            "STAGING CLEAN"
                        } else {
                            "CLEANUP CHECK"
                        },
                        if res.cleanup_ok { MINT } else { WARN },
                    );
                });
                let facts = [
                    (
                        "Packages / apps",
                        format!(
                            "{} packages · {} app IDs",
                            res.packages_matched, res.apps_matched
                        ),
                    ),
                    (
                        if res.dry_run {
                            "Would disable"
                        } else {
                            "Disabled now"
                        },
                        format!(
                            "{} disabled · {} already off · {} failed",
                            res.apps_disabled, res.apps_already_disabled, res.apps_failed
                        ),
                    ),
                    (
                        "Sentinels",
                        format!(
                            "{} created · {} existing",
                            res.markers_created, res.markers_existing
                        ),
                    ),
                    (
                        "Units",
                        format!(
                            "{} masked · {} stopped · {} failed",
                            res.units_masked, res.units_stopped, res.unit_stop_failures
                        ),
                    ),
                    ("Flags removed", res.flags_removed.to_string()),
                    (
                        "Disabled rows after",
                        res.db_disabled_rows_after
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "—".to_string()),
                    ),
                ];
                info_grid(ui, &facts);
                if let Some(path) = &res.undo_log_tv_path {
                    tiny(ui, format!("Undo on TV: {path}"));
                }
                CollapsingHeader::new("Raw output")
                    .id_salt("telemetry_raw")
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(&res.raw_output)
                                .monospace()
                                .size(12.)
                                .color(SOFT),
                        );
                    });
            });
        }
    }

    fn page_shell(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let mut run: Option<String> = None;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Root shell");
                chip(ui, "Volatile uid=0", WARN);
                if self.busy() {
                    ui.spinner();
                }
            });
            tiny(
                ui,
                "Each command re-acquires root and cleans staging. Try id, uname -a, df -h /opt.",
            );
            ui.add_space(4.);
            Frame::none()
                .fill(BG)
                .stroke(Stroke::new(1.0_f32, EDGE))
                .rounding(10.)
                .inner_margin(12.)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ScrollArea::vertical()
                        .id_salt("shell_scroll")
                        .stick_to_bottom(true)
                        .max_height(360.)
                        .min_scrolled_height(180.)
                        .show(ui, |ui| {
                            if self.view.shell_lines.is_empty() {
                                muted(ui, "No commands yet.");
                            }
                            for line in &self.view.shell_lines {
                                match line.kind {
                                    ShellLineKind::Command => {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new("root@tv:#")
                                                    .monospace()
                                                    .size(12.5)
                                                    .strong()
                                                    .color(MINT),
                                            );
                                            ui.label(
                                                RichText::new(&line.text)
                                                    .monospace()
                                                    .size(12.5)
                                                    .strong(),
                                            );
                                        });
                                    }
                                    ShellLineKind::Output => {
                                        ui.label(
                                            RichText::new(&line.text)
                                                .monospace()
                                                .size(12.)
                                                .color(FG),
                                        );
                                    }
                                    ShellLineKind::Error => {
                                        ui.label(
                                            RichText::new(&line.text)
                                                .monospace()
                                                .size(12.)
                                                .color(DANGER),
                                        );
                                    }
                                }
                            }
                            if self.task.is_some() {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    muted(ui, "Running…");
                                });
                            }
                        });
                });
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("Clear").clicked() {
                    self.view.shell_lines.clear();
                }
                for quick in [
                    "id",
                    "uname -a",
                    "df -h /opt",
                    "cat /proc/self/attr/current",
                ] {
                    if ui
                        .add_enabled(!self.busy(), Button::new(quick).small())
                        .clicked()
                    {
                        run = Some(quick.to_string());
                    }
                }
            });
            ui.add_space(4.);
            ui.horizontal(|ui| {
                let enabled = !self.busy();
                let width = (ui.available_width() - 104.).max(160.);
                let response = ui.add_enabled(
                    enabled,
                    TextEdit::singleline(&mut self.view.shell_input)
                        .hint_text("Command to run as uid=0")
                        .font(FontId::monospace(13.5))
                        .desired_width(width)
                        .margin(Margin::symmetric(12., 9.)),
                );
                if response.has_focus() {
                    if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
                        let next = match self.view.shell_history_idx {
                            None => self.view.shell_history.len().checked_sub(1),
                            Some(i) => i.checked_sub(1),
                        };
                        if let Some(i) = next {
                            if let Some(cmd) = self.view.shell_history.get(i) {
                                self.view.shell_input = cmd.clone();
                                self.view.shell_history_idx = Some(i);
                            }
                        }
                    }
                    if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                        let next = self.view.shell_history_idx.and_then(|i| i.checked_add(1));
                        match next {
                            Some(i) if i < self.view.shell_history.len() => {
                                if let Some(cmd) = self.view.shell_history.get(i) {
                                    self.view.shell_input = cmd.clone();
                                    self.view.shell_history_idx = Some(i);
                                }
                            }
                            _ => {
                                self.view.shell_input.clear();
                                self.view.shell_history_idx = None;
                            }
                        }
                    }
                    if ui.input(|i| i.key_pressed(Key::Enter)) && enabled {
                        run = Some(self.view.shell_input.clone());
                    }
                }
                if action_enabled(
                    ui,
                    enabled && !self.view.shell_input.trim().is_empty(),
                    "Run",
                )
                .clicked()
                {
                    run = Some(self.view.shell_input.clone());
                }
            });
        });
        if let Some(cmd) = run {
            actions.push(UiAction::ShellRun(cmd));
        }
    }

    fn page_profiles(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let mut reload = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "Profiles");
                if self.busy() {
                    ui.spinner();
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary(ui, "Reload").clicked() {
                        reload = true;
                    }
                });
            });
            let mut selected = self.draft.profile.clone();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Active profile").color(SOFT).size(13.5));
                ComboBox::from_id_salt("profile_select_combo")
                    .width(360.)
                    .selected_text(if selected == "auto" {
                        "Auto-match connected TV".to_string()
                    } else {
                        selected.clone()
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut selected,
                            "auto".to_string(),
                            "Auto-match connected TV",
                        );
                        for p in &self.profiles {
                            ui.selectable_value(
                                &mut selected,
                                p.id.clone(),
                                format!("{} · {}", p.name, p.status.label()),
                            );
                        }
                    });
            });
            if selected != self.draft.profile {
                let mut draft = self.draft.clone();
                draft.profile = selected;
                actions.push(UiAction::UpdateDraft(Box::new(draft)));
                actions.push(UiAction::SaveSettings);
            }
            tiny(
                ui,
                format!("External profiles: {}", external_profiles_dir().display()),
            );
            if let Some(msg) = &self.view.profiles_msg {
                tiny(ui, msg);
            }
        });
        if reload {
            actions.push(UiAction::ReloadProfiles);
        }
        ui.add_space(10.);
        for profile in self.profiles.clone() {
            card_pad(16.).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&profile.name).strong().size(16.));
                    let col = match profile.status {
                        ProfileStatus::Verified => MINT,
                        ProfileStatus::Compatible => Color32::from_rgb(128, 185, 254),
                        ProfileStatus::Experimental => WARN,
                    };
                    chip(ui, profile.status.label(), col);
                    if self.probe.as_ref().and_then(|x| x.profile_id.as_ref()) == Some(&profile.id)
                    {
                        chip(ui, "ACTIVE", MINT);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Use profile").clicked() {
                            let mut draft = self.draft.clone();
                            draft.profile = profile.id.clone();
                            actions.push(UiAction::UpdateDraft(Box::new(draft)));
                            actions.push(UiAction::SaveSettings);
                        }
                    });
                });
                let methods = profile
                    .effective_methods()
                    .iter()
                    .map(|m| format!("{}@{} (p{})", m.id, m.runtime, m.priority))
                    .collect::<Vec<_>>()
                    .join(" → ");
                tiny(ui, format!("{} · methods: {}", profile.id, methods));
                if !profile.firmware_contains.is_empty() {
                    tiny(
                        ui,
                        format!("Firmware filter: {}", profile.firmware_contains.join(" | ")),
                    );
                }
                ui.add(Label::new(RichText::new(&profile.notes).size(13.).color(SOFT)).truncate())
                    .on_hover_text(&profile.notes);
            });
            ui.add_space(8.);
        }
        CollapsingHeader::new("Add a TV or software version (profile TOML)")
            .id_salt("profile_sample")
            .show(ui, |ui| {
                ui.label(
                    RichText::new(SAMPLE_PROFILE)
                        .monospace()
                        .size(12.)
                        .color(SOFT),
                );
                if ui.small_button("Copy example").clicked() {
                    ui.ctx().copy_text(SAMPLE_PROFILE.to_string());
                }
            });
    }

    fn page_settings(&mut self, ui: &mut Ui, actions: &mut Vec<UiAction>) {
        let setup = self.setup.clone();
        let mut refresh_setup = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                heading(ui, "System & tools");
                chip(ui, format!("{} {}", setup.os_name, setup.os_version).trim(), SOFT);
                chip(ui, &setup.arch.to_uppercase(), SOFT);
                if setup.ready_to_root {
                    chip(ui, "TOOLS READY", MINT);
                } else {
                    chip(ui, "TOOLS MISSING", DANGER);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary(ui, "Re-check").clicked() {
                        refresh_setup = true;
                    }
                });
            });
            muted(ui, "OpenSSL + Samsung SDB are required for root/Home tools. Node.js and the TV cert bundle are optional (signing only).");
            let missing: Vec<&RequirementCheck> = setup.checks.iter().filter(|c| c.required && !c.ok).collect();
            if missing.is_empty() {
                tiny(ui, "All required tools detected.");
                CollapsingHeader::new("Why these tools?")
                    .id_salt("tools_why")
                    .show(ui, |ui| {
                        for c in &setup.checks {
                            ui.label(RichText::new(format!("{} · {}", c.title, c.why)).size(12.5).color(SOFT));
                        }
                    });
            } else {
                for c in missing {
                    requirement_card(ui, c);
                }
            }
            let missing_optional: Vec<&RequirementCheck> = setup
                .checks
                .iter()
                .filter(|c| c.optional && !c.ok)
                .collect();
            if !missing_optional.is_empty() {
                ui.add_space(4.);
                ui.label(RichText::new("Optional signing setup").strong().size(14.5));
                for c in missing_optional {
                    requirement_card(ui, c);
                }
            }
            if let Some(msg) = &self.view.setup_msg {
                tiny(ui, msg);
            }
        });
        if refresh_setup {
            actions.push(UiAction::RefreshSetup);
        }
        ui.add_space(10.);

        let ms = self.store.settings_or_default();
        let mut next = ms.clone();
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "Devices & cache");
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Auto refresh").color(SOFT));
                ComboBox::from_id_salt("auto_refresh_combo")
                    .selected_text(match next.auto_refresh_secs {
                        0 => "Manual only".to_string(),
                        15 => "15 seconds".to_string(),
                        30 => "30 seconds".to_string(),
                        60 => "60 seconds".to_string(),
                        120 => "2 minutes".to_string(),
                        other => format!("{other} seconds"),
                    })
                    .show_ui(ui, |ui| {
                        for (secs, label) in [
                            (0u64, "Manual only"),
                            (15, "15 seconds"),
                            (30, "30 seconds"),
                            (60, "60 seconds"),
                            (120, "2 minutes"),
                        ] {
                            ui.selectable_value(&mut next.auto_refresh_secs, secs, label);
                        }
                    });
                ui.label(RichText::new("Timeout").color(SOFT));
                ui.add(
                    egui::DragValue::new(&mut next.timeout_ms)
                        .range(300..=10_000)
                        .speed(50)
                        .suffix(" ms"),
                );
                ui.checkbox(&mut next.compact_rows, "Compact rows");
                ui.checkbox(&mut next.auto_scan_on_start, "Scan on first launch");
            });
            if next != ms {
                actions.push(UiAction::UpdateManagerSettings {
                    auto_refresh_secs: next.auto_refresh_secs,
                    timeout_ms: next.timeout_ms,
                    compact_rows: next.compact_rows,
                    auto_scan_on_start: next.auto_scan_on_start,
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Scan range").color(SOFT));
                ui.add(
                    TextEdit::singleline(&mut self.view.scan_range_input)
                        .hint_text("blank = auto-detect private /24")
                        .desired_width(260.)
                        .margin(Margin::symmetric(12., 7.)),
                );
                if secondary(ui, "Apply range").clicked() {
                    actions.push(UiAction::ApplyScanRange(self.view.scan_range_input.clone()));
                }
            });
            let cached = self.store.snapshots.len();
            tiny(
                ui,
                format!(
                    "{} saved TV(s) · {} cached snapshot(s)",
                    self.store.devices.len(),
                    cached
                ),
            );
            if secondary(ui, "Clear cached data").clicked() {
                actions.push(UiAction::ClearCache);
            }
        });
        ui.add_space(10.);

        let mut draft = self.draft.clone();
        let mut save = false;
        let mut detect_sdb = false;
        let mut detect_signer = false;
        let mut provision = false;
        let mut forget = false;
        card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "TV tools & connection");
            egui::Grid::new("settings_tool_grid")
                .num_columns(2)
                .spacing([18., 8.])
                .show(ui, |ui| {
                    ui.label(RichText::new("Host callback IP").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut draft.host_ip)
                                .desired_width(240.)
                                .hint_text("blank = auto"),
                        );
                        tiny(ui, format!("auto: {}", self.config.resolved_host_ip()));
                    });
                    ui.end_row();
                    ui.label(RichText::new("API / SDB ports").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut draft.api_port).range(1..=65535));
                        ui.add(egui::DragValue::new(&mut draft.sdb_port).range(1..=65535));
                    });
                    ui.end_row();
                    ui.label(RichText::new("SDB binary").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut draft.sdb_path)
                                .desired_width(360.)
                                .hint_text("blank = auto-discover"),
                        );
                        if secondary(ui, "Detect").clicked() {
                            detect_sdb = true;
                        }
                    });
                    ui.end_row();
                    ui.label(RichText::new("Payload override").color(SOFT));
                    ui.add(
                        TextEdit::singleline(&mut draft.payload_path)
                            .desired_width(420.)
                            .hint_text("blank = embedded payload"),
                    );
                    ui.end_row();
                    ui.label(RichText::new("Profile").color(SOFT));
                    let mut selected = draft.profile.clone();
                    ComboBox::from_id_salt("settings_profile_combo")
                        .selected_text(if selected == "auto" {
                            "Auto-match".to_string()
                        } else {
                            selected.clone()
                        })
                        .width(300.)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut selected,
                                "auto".to_string(),
                                "Auto-match connected TV",
                            );
                            for p in &self.profiles {
                                ui.selectable_value(
                                    &mut selected,
                                    p.id.clone(),
                                    format!("{} · {}", p.name, p.status.label()),
                                );
                            }
                        });
                    draft.profile = selected;
                    ui.end_row();
                    ui.label(RichText::new("WGT signing command").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut draft.sign_command)
                                .desired_width(320.)
                                .hint_text("optional: node sign.js {input} {output}"),
                        );
                        if secondary(ui, "Detect").clicked() {
                            detect_signer = true;
                        }
                        if ui
                            .add_enabled(
                                !self.busy() && self.root_verified(),
                                Button::new("Provision certs"),
                            )
                            .clicked()
                        {
                            provision = true;
                        }
                    });
                    ui.end_row();
                    ui.label(RichText::new("Signer cert bundle").color(SOFT));
                    ui.label(
                        RichText::new(if home::signer_cert_ready() {
                            "Ready · private 0600"
                        } else {
                            "Missing · provision from TV after root"
                        })
                        .size(13.)
                        .color(if home::signer_cert_ready() {
                            MINT
                        } else {
                            WARN
                        }),
                    );
                    ui.end_row();
                    ui.label(RichText::new("Safety").color(SOFT));
                    ui.checkbox(
                        &mut draft.verify_cleanup,
                        "Verify staging cleanup after each root run",
                    );
                    ui.end_row();
                    ui.label(RichText::new("Timeouts").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("request").color(SOFT).size(12.5));
                        ui.add(
                            egui::DragValue::new(&mut draft.request_timeout_ms)
                                .range(400..=15000)
                                .suffix(" ms"),
                        );
                        ui.label(RichText::new("launch").color(SOFT).size(12.5));
                        ui.add(
                            egui::DragValue::new(&mut draft.launch_timeout_s)
                                .range(20..=300)
                                .suffix(" s"),
                        );
                    });
                    ui.end_row();
                });
            if draft != self.draft {
                actions.push(UiAction::UpdateDraft(Box::new(draft.clone())));
            }
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                if action(ui, "Save & apply").clicked() {
                    save = true;
                }
                if !self.config.host.trim().is_empty()
                    && secondary(ui, "Forget target TV").clicked()
                {
                    forget = true;
                }
                if let Some(msg) = &self.view.settings_msg {
                    tiny(ui, msg);
                }
            });
        });
        if save {
            actions.push(UiAction::SaveSettings);
        }
        if detect_sdb {
            actions.push(UiAction::DetectSdb);
        }
        if detect_signer {
            actions.push(UiAction::DetectSigner);
        }
        if provision {
            actions.push(UiAction::ProvisionCerts);
        }
        if forget {
            actions.push(UiAction::ForgetTarget);
        }
        ui.add_space(10.);
        card_pad(16.).show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(ui, "Paths & privacy");
            tiny(ui, format!("Config: {}", config_path().display()));
            tiny(ui, format!("Device cache: {}", manager::store_path().display()));
            tiny(ui, format!("Undo logs: {}", data_dir().join("undo").display()));
            muted(ui, "Devices, Apps, overview and refresh use unprivileged local Tizen REST/DIAL endpoints only. Probe, Root, Home & Apps and Telemetry use the local archive-root chain; no cloud service is contacted.");
        });
    }

    fn modals(&mut self, ctx: &Context, actions: &mut Vec<UiAction>) {
        if self.view.confirm_apply {
            let (apps, markers, masks, flags, packages) = match &self.scan {
                Some(scan) => {
                    let groups: Vec<String> = self.view.selected_groups.iter().cloned().collect();
                    let plan = plan_for_scan(scan, &groups);
                    (
                        plan.apps.len(),
                        plan.markers.len(),
                        plan.masks.len(),
                        plan.flags.len(),
                        plan.packages.len(),
                    )
                }
                None => (0, 0, 0, 0, 0),
            };
            let mut close = false;
            let mut apply = false;
            Window::new("Apply telemetry cleanup")
                .collapsible(false)
                .resizable(false)
                .default_width(520.)
                .anchor(Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(RichText::new("Apply selected groups to this TV?").strong().size(17.));
                    ui.add_space(4.);
                    ui.label(format!(
                        "{packages} packages → up to {apps} app IDs disabled (already-disabled skipped)"
                    ));
                    ui.label(format!(
                        "{markers} sentinels, {masks} unit masks, {flags} autorun flags checked"
                    ));
                    ui.add_space(6.);
                    ui.label(RichText::new("Disable-only; no package is uninstalled. An undo log is written on the TV and saved locally. /run masks are session-only.").color(WARN).size(12.5));
                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        if action(ui, "Apply now").clicked() {
                            apply = true;
                            close = true;
                        }
                        if secondary(ui, "Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            if apply {
                actions.push(UiAction::TelemetryApply);
                self.view.confirm_apply = false;
            } else if close {
                self.view.confirm_apply = false;
            }
        }
        if let Some((path, content)) = self.view.undo_pending.clone() {
            let mut close = false;
            let mut restore = false;
            Window::new("Restore telemetry undo")
                .collapsible(false)
                .resizable(false)
                .default_width(560.)
                .anchor(Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("Replay this undo log as uid=0?")
                            .strong()
                            .size(17.),
                    );
                    ui.label(
                        RichText::new(path.display().to_string())
                            .monospace()
                            .size(12.)
                            .color(SOFT),
                    );
                    ui.label(format!("{} lines", content.lines().count()));
                    ScrollArea::vertical()
                        .id_salt("undo_preview")
                        .max_height(140.)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(
                                    content.lines().take(40).collect::<Vec<_>>().join("\n"),
                                )
                                .monospace()
                                .size(11.5)
                                .color(SOFT),
                            );
                        });
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                Button::new(RichText::new("Restore now").color(BG).strong())
                                    .fill(WARN)
                                    .rounding(7.),
                            )
                            .clicked()
                        {
                            restore = true;
                            close = true;
                        }
                        if secondary(ui, "Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            if restore {
                actions.push(UiAction::TelemetryUndo { path, content });
                self.view.undo_pending = None;
            } else if close {
                self.view.undo_pending = None;
            }
        }
        match self.view.home_modal.clone() {
            HomeModal::None => {}
            HomeModal::Install(info) => {
                let mut close = false;
                let mut install = false;
                Window::new("Install widget on TV")
                    .collapsible(false)
                    .resizable(false)
                    .default_width(540.)
                    .anchor(Align2::CENTER_CENTER, [0., 0.])
                    .show(ctx, |ui| {
                        ui.label(RichText::new("Install this WGT?").strong().size(17.));
                        ui.label(RichText::new(info.display_name()).strong().color(MINT));
                        ui.label(RichText::new(format!("SHA-256: {}", info.sha256)).monospace().size(11.5).color(SOFT));
                        ui.add_space(4.);
                        ui.label(RichText::new("Uploaded to per-run staging, installed globally with pkgcmd -i -t wgt --global, verified with pkgcmd -l, then staging is removed. In-place updates preserve app data.").size(12.5));
                        if !info.signed {
                            ui.label(RichText::new("This archive is unsigned; the TV will likely reject it.").color(WARN).size(12.5));
                        }
                        if info.author_cert_expired == Some(true) {
                            ui.label(RichText::new(format!("Author certificate expired at {} UTC. Sign with a current certificate before installation.", info.author_cert_expires.as_deref().unwrap_or("unknown time"))).color(WARN).size(12.5));
                        }
                        ui.add_space(8.);
                        ui.horizontal(|ui| {
                            if action(ui, "Install now").clicked() {
                                install = true;
                                close = true;
                            }
                            if secondary(ui, "Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
                if install {
                    actions.push(UiAction::InstallWgt);
                    self.view.home_modal = HomeModal::None;
                } else if close {
                    self.view.home_modal = HomeModal::None;
                }
            }
            HomeModal::Remove(ids) => {
                let mut close = false;
                let mut remove = false;
                Window::new("Remove software from TV")
                    .collapsible(false)
                    .resizable(false)
                    .default_width(540.)
                    .anchor(Align2::CENTER_CENTER, [0., 0.])
                    .show(ctx, |ui| {
                        ui.label(RichText::new("Remove the previewed packages?").strong().size(17.));
                        for id in &ids {
                            ui.label(RichText::new(id).monospace().size(12.5));
                        }
                        ui.add_space(5.);
                        ui.label(RichText::new("Uninstalling a package deletes its app data. The TV may refuse preinstalled packages. Current Home and core controls are blocked.").color(WARN).size(12.5));
                        ui.horizontal(|ui| {
                            if action(ui, "Remove selected").clicked() {
                                remove = true;
                                close = true;
                            }
                            if secondary(ui, "Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
                if remove {
                    actions.push(UiAction::RemovePackages {
                        ids,
                        dry_run: false,
                    });
                }
                if close {
                    self.view.home_modal = HomeModal::None;
                }
            }
            HomeModal::SetHome { target, startup } => {
                let current = self
                    .home_state
                    .as_ref()
                    .map(|s| s.current_home().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let mut close = false;
                let mut go = false;
                Window::new("Change TV Home")
                    .collapsible(false)
                    .resizable(false)
                    .default_width(520.)
                    .anchor(Align2::CENTER_CENTER, [0., 0.])
                    .show(ctx, |ui| {
                        ui.label(RichText::new("Change what the TV opens at Home and startup?").strong().size(17.));
                        ui.add_space(4.);
                        ui.label(format!("Home: {current} → {target}"));
                        ui.label(format!("Startup: {}", if startup { format!("set to {target}") } else { "unchanged".to_string() }));
                        ui.add_space(6.);
                        ui.label(RichText::new("Writes the native main operation as UID 5001, then buxton home_appid and startup_appid in system and user layers, and reads all values back. Previous Home is remembered for restore.").color(WARN).size(12.5));
                        ui.add_space(8.);
                        ui.horizontal(|ui| {
                            if action(ui, "Change Home").clicked() {
                                go = true;
                                close = true;
                            }
                            if secondary(ui, "Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
                if go {
                    actions.push(UiAction::HomeSet { target, startup });
                    self.view.home_modal = HomeModal::None;
                } else if close {
                    self.view.home_modal = HomeModal::None;
                }
            }
        }
    }
}

impl eframe::App for YktvRootApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.poll_messages();
        self.render_ui(ctx);
        if self.store_dirty {
            let _ = manager::save_store_to(&manager::store_path(), &self.store);
            self.store_dirty = false;
        }
        self.schedule_repaint(ctx);
    }
}

pub fn run_gui(config: AppConfig, page: Option<&str>) -> Result<(), String> {
    let start_page = page.and_then(Page::from_id).unwrap_or(Page::Overview);
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([1260.0, 820.0])
            .with_min_inner_size([860.0, 600.0])
            .with_title("YKTVRoot — Samsung Tizen companion"),
        ..Default::default()
    };
    eframe::run_native(
        "YKTVRoot",
        options,
        Box::new(move |cc| Ok(Box::new(YktvRootApp::new(cc, config, start_page)))),
    )
    .map_err(|e| format!("failed to start GUI: {e}"))
}

const SAMPLE_PROFILE: &str = r#"id = "samsung-tizen9-mynewtv-fw1"
name = "Samsung MyNewTV (Tizen 9, FW1)"
status = "experimental"          # verified | compatible | experimental
models = ["UN55XXXXXXX"]
internal_models = ["25_XXXX"]
firmware_contains = ["T-XXXX"]   # optional; empty = any software version
tizen_major = 9
notes = "What was tried and what is still unverified."
source = "Test date / evidence path"

[[methods]]                      # tried in order; first verified uid=0 wins
id = "archive-root"
runtime = "6.0"
priority = 10
notes = "Signed archive launcher route."
# Add more [[methods]] blocks as new backends are implemented."#;

fn info_from_discovered(tv: &DiscoveredTv) -> DeviceInfo {
    DeviceInfo {
        name: (!tv.name.is_empty()).then(|| tv.name.clone()),
        model_name: (!tv.model_name.is_empty()).then(|| tv.model_name.clone()),
        model: (!tv.model.is_empty()).then(|| tv.model.clone()),
        os: (!tv.os.is_empty()).then(|| tv.os.clone()),
        power_state: (!tv.power_state.is_empty()).then(|| tv.power_state.clone()),
        developer_mode: tv.developer_mode.clone(),
        developer_ip: tv.developer_ip.clone(),
        wifi_mac: tv.wifi_mac.clone(),
        firmware_version: tv.firmware_version.clone(),
        duid: None,
        network_type: None,
        resolution: None,
    }
}

fn status_text(snap: Option<&DeviceSnapshot>, online: bool, now: u64) -> String {
    match snap {
        Some(s) if online => {
            let when = s.last_success.unwrap_or(s.fetched_at);
            format!("Online · updated {}", format_age(now, when))
        }
        Some(s) if s.last_success.is_some() => {
            format!(
                "Offline · cached {}",
                format_age(now, s.last_success.unwrap_or(s.fetched_at))
            )
        }
        Some(_) => "Offline".to_string(),
        None => "Not refreshed".to_string(),
    }
}

fn info_grid(ui: &mut Ui, facts: &[(&str, impl AsRef<str>)]) {
    let width = ui.available_width();
    let cols = if width >= 900. {
        4
    } else if width >= 620. {
        3
    } else {
        2
    };
    for chunk in facts.chunks(cols) {
        ui.columns(cols, |columns| {
            for (col, (label, value)) in columns.iter_mut().zip(chunk) {
                info_tile(col, label, value.as_ref());
            }
        });
        ui.add_space(4.);
    }
}

fn requirement_card(ui: &mut Ui, check: &RequirementCheck) {
    card_pad(14.).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&check.title).strong().size(14.5));
            chip(
                ui,
                &check.status,
                if check.required { DANGER } else { WARN },
            );
        });
        if !check.detected.is_empty() {
            tiny(ui, format!("Detected: {}", check.detected));
        }
        ui.label(RichText::new(&check.why).size(13.));
        let hint = &check.hint;
        if !hint.label.is_empty() {
            ui.label(RichText::new(&hint.label).strong().size(13.).color(MINT));
        }
        if !hint.detail.is_empty() {
            tiny(ui, &hint.detail);
        }
        for cmd in &hint.commands {
            ui.horizontal_wrapped(|ui| {
                Frame::none()
                    .fill(BG)
                    .stroke(Stroke::new(1.0_f32, EDGE))
                    .rounding(6.)
                    .inner_margin(Margin::symmetric(8., 5.))
                    .show(ui, |ui| {
                        ui.label(RichText::new(cmd).monospace().size(12.));
                    });
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(cmd.clone());
                }
            });
        }
        if let Some(url) = &hint.url {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(url).monospace().size(12.).color(MINT));
                if ui.small_button("Copy URL").clicked() {
                    ui.ctx().copy_text(url.clone());
                }
            });
        }
    });
    ui.add_space(8.);
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_and_software_sections_have_direct_navigation() {
        assert!(Page::from_id("tracking") == Some(Page::Telemetry));
        assert!(Page::from_id("software") == Some(Page::HomeApps));
        assert_eq!(Page::Telemetry.label(), "Tracking");
        assert_eq!(Page::HomeApps.label(), "Software");
        assert!(Page::from_id("remote") == Some(Page::Remote));
        assert_eq!(Page::Remote.label(), "Remote");
    }

    fn test_app(page: Page) -> YktvRootApp {
        let store = ManagerStore {
            auto_scan_on_start: false,
            auto_refresh_secs: 0,
            ..Default::default()
        };
        YktvRootApp::for_test(AppConfig::default(), store, page)
    }

    fn frame(app: &mut YktvRootApp, ctx: &Context, events: Vec<Event>) -> FullOutput {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1260., 820.))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| {
            app.poll_messages();
            app.render_ui(ctx);
        })
    }

    fn has_text(output: &FullOutput, text: &str) -> bool {
        output
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape, Shape::Text(t) if t.galley.text().contains(text)))
    }

    fn click_label(app: &mut YktvRootApp, ctx: &Context, label: &str) {
        let pos = frame(app, ctx, vec![])
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text() == label => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("Missing control: {label}"));
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(app, ctx, vec![Event::PointerMoved(pos), click(true)]);
        frame(app, ctx, vec![click(false)]);
    }

    fn readiness_report(port_open: bool) -> ProbeReport {
        ProbeReport {
            target: "192.0.2.1".into(),
            host_ip: "192.0.2.2".into(),
            probed_at: String::new(),
            device_online: true,
            device: None,
            device_error: None,
            raw_device_json: None,
            ports: vec![crate::model::PortInfo {
                port: 26101,
                open: port_open,
                service: "SDB daemon".into(),
                latency_ms: 0,
            }],
            profile_id: None,
            profile_name: None,
            profile_status: None,
            profile_reason: String::new(),
            methods: vec![],
            checks: vec![],
            ready_to_exploit: port_open,
            sdb_path: None,
            sdb_state: None,
            payload_source: String::new(),
            payload_sha256: String::new(),
        }
    }

    #[test]
    fn first_run_links_the_selected_tv_to_readiness() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut app = test_app(Page::Overview);
        let output = frame(&mut app, &ctx, vec![]);
        assert!(has_text(&output, "Scan local network"));
        assert!(!has_text(&output, "Check root readiness"));

        app.config.host = "192.0.2.1".into();
        app.store.upsert_device("192.0.2.1", None, 1);
        for page in [Page::Overview, Page::Devices] {
            app.view.page = page;
            click_label(&mut app, &ctx, "Check root readiness");
            assert!(app.view.page == Page::Probe);
            assert!(!app.busy());
        }
    }

    #[test]
    fn closed_developer_port_explains_how_to_retry() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut app = test_app(Page::Probe);
        app.config.host = "192.0.2.1".into();
        app.probe = Some(readiness_report(false));

        let output = frame(&mut app, &ctx, vec![]);
        assert!(has_text(&output, "SDB developer port 26101 is closed"));
        assert!(has_text(&output, "Host PC IP"));
        assert!(has_text(&output, "run Probe again"));
        assert!(!has_text(&output, "Open Root"));
    }

    #[test]
    fn ready_probe_and_verified_root_link_to_the_next_pages() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut app = test_app(Page::Probe);
        app.config.host = "192.0.2.1".into();
        app.probe = Some(readiness_report(true));

        click_label(&mut app, &ctx, "Open Root");
        assert!(app.view.page == Page::Root);
        let output = frame(&mut app, &ctx, vec![]);
        assert!(has_text(&output, "Obtain root"));
        assert!(!has_text(&output, "Open Tracking"));
        assert!(!has_text(&output, "Open Software"));
        assert!(!app.busy());

        app.root_proof = Some(RootProof {
            target: "192.0.2.1".into(),
            package: String::new(),
            method: String::new(),
            started_utc: String::new(),
            finished_utc: String::new(),
            launch_seconds: 0.,
            uid_line: Some("uid=0(root)".into()),
            smack: None,
            authenticated_root: true,
            marker_seen: true,
            command_output: "uid=0(root)".into(),
            raw_output: String::new(),
            cleanup: crate::model::CleanupReport {
                staging_absent: true,
                archive_absent: true,
                signature_absent: true,
                error: None,
            },
            log: vec![],
        });
        for (label, page, preview) in [
            ("Open Tracking", Page::Telemetry, "Dry-run"),
            ("Open Software", Page::HomeApps, "Scan Home & Apps"),
        ] {
            app.view.page = Page::Root;
            click_label(&mut app, &ctx, label);
            assert!(app.view.page == page);
            assert!(has_text(&frame(&mut app, &ctx, vec![]), preview));
            assert!(!app.busy());
        }

        app.view.page = Page::Root;
        app.root_proof.as_mut().unwrap().target = "192.0.2.3".into();
        let output = frame(&mut app, &ctx, vec![]);
        assert!(!has_text(&output, "Open Tracking"));
        assert!(!has_text(&output, "Open Software"));
    }

    #[test]
    fn task_log_preserves_wrapped_rows_across_scrolling_and_resizing() {
        let ctx = Context::default();
        art::style(&ctx);
        let viewport_height = 160.;
        let render = |log: &mut TaskLog, width, offset| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 200.))),
                ..Default::default()
            };
            let mut height = 0.;
            let output = ctx.run(input, |ctx| {
                CentralPanel::default().show(ctx, |ui| {
                    height = ScrollArea::vertical()
                        .max_height(viewport_height)
                        .scroll_bar_visibility(scroll_area::ScrollBarVisibility::AlwaysHidden)
                        .vertical_scroll_offset(offset)
                        .show(ui, |ui| log.show(ui))
                        .content_size
                        .y;
                });
            });
            let rows = output
                .shapes
                .into_iter()
                .filter_map(|shape| match shape.shape {
                    Shape::Text(t) => Some((t.galley.text().to_owned(), t.visual_bounding_rect())),
                    _ => None,
                })
                .collect::<Vec<_>>();
            (height, rows)
        };
        let mut log = TaskLog::default();
        for i in 0..=240 {
            log.push(format!("Entry {i} {}", "wrapped text ".repeat(i % 5)));
        }
        let (wide, top) = render(&mut log, 600., 0.);
        assert!(top[0].0.starts_with("Entry 240 "));
        let (height, middle) = render(&mut log, 600., 1200.);
        assert_eq!(height, wide);
        assert!(!middle.is_empty());
        assert_ne!(middle, top);
        let (narrow, _) = render(&mut log, 240., 0.);
        assert!(narrow > wide);
        let bottom = render(&mut log, 240., narrow - viewport_height);
        assert_eq!(bottom.0, narrow);
        assert!(bottom.1.last().unwrap().0.starts_with("Entry 1 "));
        assert_eq!(render(&mut log, 600., 1200.), (wide, middle));
        log.push("Newest".into());
        assert_eq!(render(&mut log, 600., 0.).1[0].0, "Newest");
    }

    #[test]
    fn settled_pages_do_not_schedule_continuous_frames() {
        let ctx = Context::default();
        art::style(&ctx);
        for page in [
            Page::Overview,
            Page::Devices,
            Page::Apps,
            Page::Probe,
            Page::Root,
            Page::HomeApps,
            Page::Telemetry,
            Page::Shell,
            Page::Activity,
            Page::Profiles,
            Page::Settings,
        ] {
            let mut app = test_app(page);
            for _ in 0..20 {
                frame(&mut app, &ctx, vec![]);
            }
            let out = frame(&mut app, &ctx, vec![]);
            let delay = out.viewport_output[&ViewportId::ROOT].repaint_delay;
            assert_eq!(delay, Duration::MAX, "{} kept repainting", page.label());
        }
    }

    #[test]
    fn manual_refresh_waits_for_user_even_without_cached_data() {
        let mut app = test_app(Page::Overview);
        app.store.upsert_device("192.0.2.1", None, 1);
        app.maybe_auto();
        assert!(!app.any_network_task());
        let ctx = Context::default();
        art::style(&ctx);
        let out = frame(&mut app, &ctx, vec![]);
        assert!(!out
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape, Shape::Text(t) if t.galley.text() == "OFFLINE")));
    }

    #[test]
    fn first_timeout_waits_for_the_refresh_interval() {
        let mut app = test_app(Page::Overview);
        app.store.auto_refresh_secs = 60;
        app.store.upsert_device("192.0.2.1", None, 1);
        let now = now_unix();
        assert_eq!(app.refresh_delay(now), Some(Duration::ZERO));
        app.store
            .apply_snapshot_error("192.0.2.1", "timeout".into(), now);
        app.maybe_auto();
        assert!(!app.any_network_task());
        assert_eq!(app.refresh_delay(now + 59), Some(Duration::from_secs(1)));
        assert_eq!(app.refresh_delay(now + 60), Some(Duration::ZERO));
    }

    #[test]
    fn late_refresh_cannot_restore_a_removed_tv() {
        let mut app = test_app(Page::Devices);
        let ip = "192.0.2.1";
        app.store.upsert_device(ip, None, 1);
        app.refreshing = Some(RefreshState::Running);
        app.store.remove_device(ip);
        app.handle_msg(BgMsg::Refresh {
            ip: ip.into(),
            manual: true,
            result: Ok((DeviceInfo::default(), BTreeMap::new())),
        });
        assert!(app.store.devices.is_empty());
        assert!(app.store.snapshots.is_empty());
        assert!(app.view.toast.is_none());
    }

    #[test]
    fn clearing_cache_discards_a_pending_reply() {
        let mut app = test_app(Page::Overview);
        let ip = "192.0.2.1";
        app.store.upsert_device(ip, None, 1);
        app.refreshing = Some(RefreshState::Running);
        app.apply_actions(vec![UiAction::ClearCache]);
        app.handle_msg(BgMsg::Refresh {
            ip: ip.into(),
            manual: true,
            result: Err("timeout".into()),
        });
        assert!(app.store.snapshots.is_empty());
        assert!(!app.any_network_task());
        assert_eq!(app.store.active_ip.as_deref(), Some(ip));
    }

    fn apps_text(app: &mut YktvRootApp) -> Vec<String> {
        let ctx = Context::default();
        art::style(&ctx);
        frame(app, &ctx, vec![])
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn apps_distinguish_visible_background_and_cached_state() {
        let mut app = test_app(Page::Apps);
        let ip = "192.0.2.1";
        let runtime = manager::AppRuntime {
            available: true,
            running: true,
            version: Some("1.2.3".into()),
            ..Default::default()
        };
        let apps = BTreeMap::from([
            ("youtube".into(), runtime.clone()),
            (
                "netflix".into(),
                manager::AppRuntime {
                    visible: true,
                    ..runtime
                },
            ),
        ]);
        app.store
            .apply_snapshot_success(ip, DeviceInfo::default(), apps, 100);
        let live = apps_text(&mut app);
        assert!(live.iter().any(|s| s == "On screen: Netflix"), "{live:?}");
        assert!(live.iter().any(|s| s == "Running"));
        app.store.apply_snapshot_error(ip, "timeout".into(), 120);
        let cached = apps_text(&mut app);
        assert!(cached
            .iter()
            .any(|s| s.contains("Offline") && s.contains("cached")));
        assert!(cached.iter().any(|s| s == "1.2.3"));
        assert!(!cached
            .iter()
            .any(|s| s.starts_with("On screen")
                || matches!(s.as_str(), "Running" | "Close" | "Launch")));
    }

    #[test]
    fn current_reply_replaces_offline_state() {
        let mut app = test_app(Page::Apps);
        let ip = "192.0.2.1";
        app.store.upsert_device(ip, None, 1);
        app.store.apply_snapshot_error(ip, "timeout".into(), 100);
        app.refreshing = Some(RefreshState::Running);
        app.handle_msg(BgMsg::Refresh {
            ip: ip.into(),
            manual: true,
            result: Ok((DeviceInfo::default(), BTreeMap::new())),
        });
        assert!(app.store.active_is_online());
        assert!(!app.any_network_task());
        let texts = apps_text(&mut app);
        assert!(!texts
            .iter()
            .any(|s| s.contains("Offline") || s == "Not found"));
        assert!(texts.iter().any(|s| s == "Unknown"));
    }

    #[test]
    fn saved_device_name_and_details_are_on_separate_lines() {
        for compact in [false, true] {
            for width in [580., 980.] {
                let ctx = Context::default();
                art::style(&ctx);
                let mut app = test_app(Page::Devices);
                app.store.compact_rows = compact;
                let info = DeviceInfo {
                    name: Some("Living Room ".repeat(20)),
                    model_name: Some("Test Model ".repeat(20)),
                    ..Default::default()
                };
                app.store.upsert_device("192.0.2.1", Some(&info), 1);
                let out = ctx.run(
                    RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 820.))),
                        ..Default::default()
                    },
                    |ctx| {
                        CentralPanel::default()
                            .show(ctx, |ui| app.page_devices(ui, &mut Vec::new()));
                    },
                );
                let bounds = |prefix: &str| {
                    out.shapes
                        .iter()
                        .find_map(|shape| match &shape.shape {
                            Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                                Some(t.visual_bounding_rect())
                            }
                            _ => None,
                        })
                        .unwrap()
                };
                let name = bounds("Living Room");
                let details = bounds("192.0.2.1");
                let select = bounds("Selected");
                assert!(
                    name.right() < select.left() && details.right() < select.left(),
                    "{name:?} {details:?} {select:?}"
                );
                assert!(
                    name.bottom() <= details.top(),
                    "{compact} {width} {name:?} {details:?}"
                );
            }
        }
    }

    #[test]
    fn clearing_app_search_restores_results_on_release() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut app = test_app(Page::Apps);
        app.store.upsert_device("192.0.2.1", None, 1);
        app.view.app_search = "net".into();
        let out = frame(&mut app, &ctx, vec![]);
        let pos = out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text() == "Clear" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(&mut app, &ctx, vec![Event::PointerMoved(pos), click(true)]);
        let out = frame(&mut app, &ctx, vec![click(false)]);
        assert!(app.view.app_search.is_empty());
        assert!(out.shapes.iter().any(|shape| matches!(&shape.shape,
            Shape::Text(t) if t.galley.text() == "YouTube")));
    }

    #[test]
    fn apps_filter_recomputes_rows() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut app = test_app(Page::Apps);
        app.store.upsert_device("192.0.2.1", None, 1);
        app.view.app_category = Some(1);
        frame(&mut app, &ctx, vec![]);
        assert_eq!(app.view.app_rows, vec![6]);
        app.view.app_category = None;
        app.view.app_search = "net".into();
        frame(&mut app, &ctx, vec![]);
        assert_eq!(app.view.app_rows, vec![1]);
    }

    #[test]
    fn cached_device_pages_settle_without_repaint() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut store = ManagerStore {
            auto_scan_on_start: false,
            auto_refresh_secs: 0,
            ..Default::default()
        };
        let info = DeviceInfo {
            name: Some("Test TV".into()),
            model_name: Some("UN50UFBXZA".into()),
            os: Some("Tizen".into()),
            power_state: Some("on".into()),
            resolution: Some("3840x2160".into()),
            ..Default::default()
        };
        store.upsert_device("192.168.1.50", Some(&info), 100);
        store.select_device("192.168.1.50");
        let mut apps = BTreeMap::new();
        apps.insert(
            "youtube".into(),
            manager::AppRuntime {
                available: true,
                version: Some("2.1.527".into()),
                ..Default::default()
            },
        );
        store.apply_snapshot_success("192.168.1.50", info, apps, 100);
        let config = AppConfig {
            host: "192.168.1.50".into(),
            ..Default::default()
        };
        for page in [Page::Overview, Page::Devices, Page::Apps, Page::Settings] {
            let mut app = YktvRootApp::for_test(config.clone(), store.clone(), page);
            for _ in 0..20 {
                frame(&mut app, &ctx, vec![]);
            }
            let out = frame(&mut app, &ctx, vec![]);
            assert_eq!(
                out.viewport_output[&ViewportId::ROOT].repaint_delay,
                Duration::MAX,
                "{} with cached data kept repainting",
                page.label()
            );
        }
    }

    #[test]
    fn cached_snapshot_renders_offline_device() {
        let ctx = Context::default();
        art::style(&ctx);
        let mut store = ManagerStore {
            auto_scan_on_start: false,
            auto_refresh_secs: 0,
            ..Default::default()
        };
        let info = DeviceInfo {
            name: Some("Test TV".into()),
            model_name: Some("UN50UFBXZA".into()),
            os: Some("Tizen".into()),
            power_state: Some("on".into()),
            ..Default::default()
        };
        store.upsert_device("192.168.1.50", Some(&info), 100);
        store.select_device("192.168.1.50");
        store.apply_snapshot_success("192.168.1.50", info, BTreeMap::new(), 100);
        store.apply_snapshot_error("192.168.1.50", "timeout".into(), 160);
        let mut app = YktvRootApp::for_test(AppConfig::default(), store, Page::Overview);
        let out = frame(&mut app, &ctx, vec![]);
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        assert!(texts.iter().any(|t| t.contains("Test TV")));
        assert!(texts.iter().any(|t| t.contains("OFFLINE")));
    }
}
