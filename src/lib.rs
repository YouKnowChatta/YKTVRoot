pub mod app;
pub mod archive_root;
pub mod art;
pub mod callback;
pub mod config;
pub mod discover;
pub mod home;
pub mod http;
pub mod manager;
pub mod model;
pub mod probe;
pub mod remote;
pub mod requirements;
pub mod sdb;
pub mod telemetry;

use crate::archive_root::{
    archive_root_exec, root_exec, telemetry_apply_raw, telemetry_scan_raw, RootRequest,
};
use crate::config::{undo_dir, AppConfig};
use crate::model::{
    CleanupReport, DeviceProfile, ProbeReport, RootProof, TelemetryApplyResult, TelemetryScan,
};
use crate::telemetry::{
    build_apply_script, parse_apply_result, parse_scan, plan_for_scan, undo_replay_command,
};
use chrono::Utc;
use std::fs;
use std::path::PathBuf;

pub fn perform_probe(
    config: &AppConfig,
    profiles: &[DeviceProfile],
    log: &mut dyn FnMut(&str),
) -> ProbeReport {
    probe::run_probe(config, profiles, log)
}

pub fn perform_root_exec(
    req: &RootRequest,
    runtime: &str,
    command: &str,
    log: &mut dyn FnMut(&str),
) -> Result<RootProof, String> {
    root_exec(req, runtime, command, log)
}

pub fn perform_scan(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(TelemetryScan, RootProof), String> {
    let proof = telemetry_scan_raw(req, runtime, log)?;
    if !proof.authenticated_root {
        return Err(format!(
            "root was not authenticated during telemetry scan (cleanup_ok={})",
            proof.cleanup.all_absent()
        ));
    }
    if !proof.cleanup.all_absent() {
        log("warning: staging cleanup was not fully verified after scan");
    }
    let scan = parse_scan(
        target,
        Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        &proof.command_output,
    );
    Ok((scan, proof))
}

pub fn perform_apply(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    scan: &TelemetryScan,
    selected_groups: &[String],
    dry_run: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(TelemetryApplyResult, RootProof), String> {
    let plan = plan_for_scan(scan, selected_groups);
    log(&format!(
        "Telemetry plan: {} packages, {} app IDs, {} markers, {} unit masks, {} flags",
        plan.packages.len(),
        plan.apps.len(),
        plan.markers.len(),
        plan.masks.len(),
        plan.flags.len()
    ));
    let script = build_apply_script(&plan, dry_run);
    let proof = telemetry_apply_raw(req, runtime, &script, log)?;
    let mut result = parse_apply_result(
        target,
        dry_run,
        &proof.command_output,
        proof.authenticated_root,
        proof.cleanup.all_absent(),
        Some(&plan),
    );
    if !proof.authenticated_root {
        return Err(format!(
            "root was not authenticated during telemetry {}",
            if dry_run { "dry-run" } else { "apply" }
        ));
    }
    if !dry_run {
        if let Some(content) = &result.undo_content {
            match save_undo(content) {
                Ok(path) => result.undo_local_path = Some(path.display().to_string()),
                Err(e) => log(&format!("warning: could not save local undo copy: {e}")),
            }
        }
    }
    Ok((result, proof))
}

pub fn save_undo(content: &str) -> Result<PathBuf, String> {
    let dir = undo_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let mut path = dir.join(format!("yktvroot-undo-{stamp}.sh"));
    let mut n = 1u32;
    while path.exists() {
        path = dir.join(format!("yktvroot-undo-{stamp}-{n}.sh"));
        n += 1;
    }
    fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

pub fn list_undos() -> Vec<PathBuf> {
    let dir = undo_dir();
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("sh"))
                .filter_map(|e| {
                    let p = e.path();
                    let modified = e.metadata().ok()?.modified().ok()?;
                    Some((modified, p))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    files.into_iter().map(|(_, p)| p).collect()
}

pub fn latest_undo() -> Option<(PathBuf, String)> {
    let path = list_undos().into_iter().next()?;
    let content = fs::read_to_string(&path).ok()?;
    Some((path, content))
}

pub fn perform_undo(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    undo_content: &str,
    undo_label: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(TelemetryApplyResult, RootProof), String> {
    let cmd = undo_replay_command(undo_content, undo_label);
    let proof = archive_root_exec(req, runtime, &cmd, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated during undo".to_string());
    }
    let mut result = TelemetryApplyResult {
        target: target.to_string(),
        dry_run: false,
        raw_output: proof.command_output.clone(),
        root_authenticated: proof.authenticated_root,
        cleanup_ok: proof.cleanup.all_absent(),
        ..Default::default()
    };
    result.undo_content = Some(undo_content.to_string());
    for line in proof.command_output.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("db_disabled_rows_after=") {
            result.db_disabled_rows_after = v.trim().parse().ok();
        }
        if t.starts_with("YKTVROOT_UNDO_DONE") || t.starts_with("db_disabled_rows_after=") {
            result.summary_lines.push(t.to_string());
        }
    }
    Ok((result, proof))
}

pub fn perform_home_scan(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(crate::home::HomeState, RootProof), String> {
    crate::home::perform_home_scan(target, req, runtime, log)
}

pub fn perform_install_wgt(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    local_wgt: &std::path::Path,
    log: &mut dyn FnMut(&str),
) -> Result<(crate::home::WgtInstallResult, RootProof), String> {
    crate::home::perform_install_wgt(target, req, runtime, local_wgt, log)
}

pub fn perform_set_home(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    target_app: &str,
    set_startup: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(crate::home::HomeSetResult, RootProof), String> {
    crate::home::perform_set_home(target, req, runtime, target_app, set_startup, log)
}

pub fn perform_launch_app(
    target: &str,
    req: &RootRequest,
    runtime: &str,
    app_id: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(crate::home::AppLaunchResult, RootProof), String> {
    crate::home::perform_launch_app(target, req, runtime, app_id, log)
}

pub fn default_cleanup() -> CleanupReport {
    CleanupReport {
        staging_absent: true,
        archive_absent: true,
        signature_absent: true,
        error: None,
    }
}
