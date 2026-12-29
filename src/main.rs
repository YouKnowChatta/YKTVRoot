use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use yktvroot::archive_root::RootRequest;
use yktvroot::config::{build_method_choices, discover_sdb, load_config, load_profiles, AppConfig};
use yktvroot::discover::discover_tvs;
use yktvroot::home as tvhome;
use yktvroot::http::http_get;
use yktvroot::model::DeviceInfo;
use yktvroot::model::{CheckStatus, TelemetryApplyResult};
use yktvroot::requirements::detect_system;
use yktvroot::telemetry::{all_group_ids, all_groups, normalize_group_ids, plan_for_scan};
use yktvroot::{
    app, latest_undo, list_undos, perform_apply, perform_home_scan, perform_install_wgt,
    perform_launch_app, perform_probe, perform_root_exec, perform_scan, perform_set_home,
    perform_undo,
};

#[derive(Parser, Debug)]
#[command(
    name = "yktvroot",
    version,
    about = "YKTVRoot - Samsung Tizen TV manager, root, tracking, software and remote toolkit"
)]
struct Cli {
    #[arg(
        long,
        help = "Launch the native desktop UI (default when no subcommand is given)"
    )]
    gui: bool,
    #[arg(long, global = true, help = "Override target TV IP for this run")]
    host: Option<String>,
    #[arg(long, global = true, help = "Override host callback IP for this run")]
    host_ip: Option<String>,
    #[arg(long, global = true, help = "Override SDB binary path for this run")]
    sdb: Option<String>,
    #[arg(
        long,
        global = true,
        help = "Override profile id for this run (\"auto\" or a profile id)"
    )]
    profile: Option<String>,
    #[arg(
        long,
        help = "Start the desktop UI on a page: overview, devices, apps, remote, probe, root, software, tracking, shell, activity, profiles, settings"
    )]
    page: Option<String>,
    #[arg(
        long,
        global = true,
        help = "Machine-readable JSON output (logs go to stderr)"
    )]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    #[command(about = "Scan local private IPv4 ranges for Samsung Tizen TVs")]
    Discover {
        #[arg(
            long,
            help = "Optional range or single IP, e.g. 192.168.1.0/24 or 192.168.1.50"
        )]
        range: Option<String>,
    },
    #[command(
        about = "Show required host tools, OS-specific install commands and why each is needed"
    )]
    Doctor,
    #[command(
        about = "Read-only probe: device API, ports, developer gate, SDB, OpenSSL, profile and root methods"
    )]
    Probe,
    #[command(about = "Acquire uid=0 through the signed archive-root chain and verify it")]
    Exploit {
        #[arg(
            long,
            help = "Command to run inside the root shell",
            default_value = "id; echo '---'; uname -a; echo '---'; cat /proc/self/attr/current 2>/dev/null"
        )]
        command: String,
    },
    #[command(about = "Telemetry inventory, apply and undo")]
    Telemetry {
        #[command(subcommand)]
        cmd: TelemetryCmd,
    },
    #[command(about = "Root command runner and interactive root shell")]
    Root {
        #[command(subcommand)]
        cmd: RootCmd,
    },
    #[command(
        about = "Custom home screens and widgets: inspect, sign, install, assign Home, launch apps"
    )]
    Home {
        #[command(subcommand)]
        cmd: HomeCmd,
    },
    #[command(about = "List device profiles")]
    Profiles,
}

#[derive(Subcommand, Debug)]
enum HomeCmd {
    #[command(
        about = "Read current Home/startup assignment, widget packages and launchable apps as root"
    )]
    Scan,
    #[command(
        about = "Inspect a .wgt manifest, signature state, author certificate expiry and hash locally"
    )]
    Inspect {
        #[arg(help = "Path to the .wgt file")]
        file: PathBuf,
    },
    #[command(about = "Sign an unsigned .wgt using the configured local signer command")]
    Sign {
        #[arg(help = "Path to the unsigned .wgt file")]
        file: PathBuf,
        #[arg(long, help = "Optional output path for the signed widget")]
        output: Option<PathBuf>,
    },
    #[command(
        about = "Read the TV's existing Samsung cert bundle into the app's private config (not logged)"
    )]
    ProvisionCerts,
    #[command(
        about = "Upload a signed .wgt via staging, install with pkgcmd, verify and clean up"
    )]
    Install {
        #[arg(help = "Path to the signed .wgt file")]
        file: PathBuf,
        #[arg(long, short = 'y', help = "Skip the interactive confirmation prompt")]
        yes: bool,
    },
    #[command(about = "Assign Home (and startup) to an installed launchable app id")]
    Set {
        #[arg(help = "Application id to assign, e.g. CoastLnchr.Coast")]
        app_id: String,
        #[arg(long, help = "Leave the startup app unchanged")]
        no_startup: bool,
        #[arg(long, short = 'y', help = "Skip the interactive confirmation prompt")]
        yes: bool,
    },
    #[command(about = "Launch an installed app by id")]
    Launch {
        #[arg(help = "Application id to launch")]
        app_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum TelemetryCmd {
    #[command(
        about = "Scan current package, app, marker, unit and flag state as root (read-only)"
    )]
    Scan,
    #[command(about = "Apply selected telemetry groups (disable-only, writes an undo log)")]
    Apply {
        #[arg(
            long,
            value_delimiter = ',',
            help = "Comma-separated group ids, or \"all\". Defaults to the saved selection."
        )]
        groups: Option<Vec<String>>,
        #[arg(long, conflicts_with = "groups", help = "Select every telemetry group")]
        all: bool,
        #[arg(
            long,
            help = "Show the plan and run the script in dry-run mode (no changes)"
        )]
        dry_run: bool,
        #[arg(long, short = 'y', help = "Skip the interactive confirmation prompt")]
        yes: bool,
    },
    #[command(about = "Replay a saved undo log as root")]
    Undo {
        #[arg(help = "Undo log file (defaults to the latest local undo)")]
        file: Option<PathBuf>,
        #[arg(long, help = "List local undo logs")]
        list: bool,
        #[arg(long, short = 'y', help = "Skip the interactive confirmation prompt")]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum RootCmd {
    #[command(about = "Run one command as uid=0 through the archive-root chain")]
    Exec {
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            help = "Command and arguments to run as uid=0"
        )]
        command: Vec<String>,
    },
    #[command(about = "Interactive root shell (each command re-acquires uid=0 and cleans up)")]
    Shell,
}

struct Output {
    json: bool,
}

impl Output {
    fn log(&self, msg: &str) {
        if self.json {
            eprintln!("{msg}");
        } else {
            println!("{msg}");
        }
    }
    fn json<T: serde::Serialize>(&self, value: &T) -> Result<(), String> {
        println!(
            "{}",
            serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
        );
        Ok(())
    }
}

fn effective_config(cli: &Cli) -> AppConfig {
    let mut config = load_config();
    if let Some(host) = &cli.host {
        config.host = host.trim().to_string();
    }
    if let Some(host_ip) = &cli.host_ip {
        config.host_ip = host_ip.trim().to_string();
    }
    if let Some(sdb) = &cli.sdb {
        config.sdb_path = sdb.trim().to_string();
    }
    if let Some(profile) = &cli.profile {
        config.profile = profile.trim().to_string();
    }
    config
}

fn root_request(config: &AppConfig) -> Result<RootRequest, String> {
    if config.host.trim().is_empty() {
        return Err("No target TV selected. Run `yktvroot discover` to scan your local network, then pass --host <ip> (or set host in ~/.config/yktvroot/config.toml).".to_string());
    }
    let sdb = if !config.sdb_path.trim().is_empty() {
        let p = PathBuf::from(config.sdb_path.trim());
        if p.is_file() {
            p
        } else {
            discover_sdb(config).ok_or_else(|| {
                format!(
                    "configured SDB path '{}' does not exist and auto-discovery found none",
                    config.sdb_path
                )
            })?
        }
    } else {
        discover_sdb(config).ok_or_else(|| {
            "SDB binary not found. Pass --sdb /path/to/sdb or install Samsung SDB / Tizen Studio."
                .to_string()
        })?
    };
    let profiles = load_profiles();
    let explicit =
        !config.profile.trim().is_empty() && !config.profile.eq_ignore_ascii_case("auto");
    if explicit && !profiles.iter().any(|p| p.id == config.profile) {
        return Err(format!("profile '{}' was not found", config.profile));
    }

    let device = http_get(
        &config.host,
        config.api_port,
        "/api/v2/",
        config.request_timeout_ms.max(400),
    )
    .ok()
    .filter(|r| r.status == 200)
    .and_then(|r| serde_json::from_str::<serde_json::Value>(&r.body).ok())
    .map(|v| DeviceInfo::from_api_json(&v));
    let choices = build_method_choices(config, &profiles, device.as_ref());
    let mut req = RootRequest::from_config(config, sdb);
    if !choices.is_empty() {
        req.methods = choices.iter().map(|c| c.to_method()).collect();
    } else {
        req.methods = vec![yktvroot::archive_root::default_method(&runtime_for(config))];
    }
    Ok(req)
}

fn runtime_for(config: &AppConfig) -> String {
    let profiles = load_profiles();
    if !config.profile.trim().is_empty() && !config.profile.eq_ignore_ascii_case("auto") {
        if let Some(p) = profiles.iter().find(|p| p.id == config.profile) {
            if let Some(m) = p.effective_methods().first() {
                return m.runtime.clone();
            }
        }
    }
    profiles
        .iter()
        .find(|p| p.id == "samsung-tizen9-u8000f")
        .and_then(|p| p.effective_methods().first().map(|m| m.runtime.clone()))
        .unwrap_or_else(|| "6.0".to_string())
}

fn resolve_cli_groups(
    config: &AppConfig,
    groups: Option<Vec<String>>,
    all: bool,
) -> Result<Vec<String>, String> {
    if all {
        return Ok(all_group_ids());
    }
    let requested = match groups {
        Some(list) => list,
        None => config.selected_groups(),
    };
    if requested.iter().any(|g| g.eq_ignore_ascii_case("all")) {
        return Ok(all_group_ids());
    }
    let unknown: Vec<String> = requested
        .iter()
        .filter(|g| !all_groups().iter().any(|d| d.id == g.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "unknown telemetry group(s): {}. Valid groups: {}",
            unknown.join(", "),
            all_groups()
                .iter()
                .map(|g| g.id)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(normalize_group_ids(&requested))
}

fn confirm(prompt: &str, yes: bool) -> Result<bool, String> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err("stdin is not a terminal; pass --yes to confirm".to_string());
    }
    print!("{prompt} [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn print_probe(report: &yktvroot::model::ProbeReport) {
    println!("YKTVRoot probe — target {}", report.target);
    println!("  host callback : {}", report.host_ip);
    if let Some(d) = &report.device {
        println!(
            "  device        : {} · {} · {} · power={}",
            d.display_name(),
            d.display_model(),
            d.os.as_deref().unwrap_or("?"),
            d.power_state.as_deref().unwrap_or("?")
        );
        println!(
            "  developer     : mode={} ip={}",
            d.developer_mode.as_deref().unwrap_or("?"),
            d.developer_ip.as_deref().unwrap_or("?")
        );
    } else {
        println!(
            "  device        : offline ({})",
            report.device_error.as_deref().unwrap_or("no response")
        );
    }
    println!(
        "  profile       : {} ({}) — {}",
        report.profile_name.as_deref().unwrap_or("none"),
        report
            .profile_status
            .map(|s| s.label())
            .unwrap_or("NO MATCH"),
        report.profile_reason
    );
    println!(
        "  SDB           : {} ({})",
        report.sdb_path.as_deref().unwrap_or("not found"),
        report.sdb_state.as_deref().unwrap_or("not checked")
    );
    println!("  payload       : {}", report.payload_source);
    println!("  payload sha256: {}", report.payload_sha256);
    let open: Vec<String> = report
        .ports
        .iter()
        .filter(|p| p.open)
        .map(|p| format!("{} {}", p.port, p.service))
        .collect();
    println!(
        "  open ports    : {}",
        if open.is_empty() {
            "none".to_string()
        } else {
            open.join(", ")
        }
    );
    println!("  checks:");
    for c in &report.checks {
        let glyph = match c.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Info => "INFO",
        };
        println!("    [{glyph}] {} — {}", c.title, c.detail);
    }
    println!(
        "  verdict       : {}",
        if report.ready_to_exploit {
            "READY to exploit"
        } else {
            "BLOCKED — resolve failed checks first"
        }
    );
}

fn print_root_proof(proof: &yktvroot::model::RootProof, show_output: bool) {
    println!(
        "  root          : {}",
        if proof.authenticated_root {
            "VERIFIED uid=0"
        } else {
            "NOT VERIFIED"
        }
    );
    println!("  package       : {}", proof.package);
    println!("  launch time   : {:.2}s", proof.launch_seconds);
    if let Some(uid) = &proof.uid_line {
        println!("  id            : {uid}");
    }
    if let Some(smack) = &proof.smack {
        println!("  smack         : {smack}");
    }
    println!(
        "  cleanup       : {} (staging={} archive={} signature={} error={:?})",
        if proof.cleanup.all_absent() {
            "CLEAN"
        } else {
            "CHECK"
        },
        proof.cleanup.staging_absent,
        proof.cleanup.archive_absent,
        proof.cleanup.signature_absent,
        proof.cleanup.error
    );
    if show_output {
        println!("  --- output ---");
        println!("{}", proof.command_output);
        println!("  --- end output ---");
    }
}

fn print_apply_result(res: &TelemetryApplyResult) {
    println!(
        "  mode           : {}",
        if res.dry_run {
            "DRY RUN (no changes made)"
        } else {
            "APPLIED"
        }
    );
    println!(
        "  plan           : {} packages, {} app IDs",
        res.packages_matched, res.apps_matched
    );
    if res.dry_run {
        println!("  would disable  : {}", res.apps_disabled);
        println!("  already off    : {}", res.apps_already_disabled);
        println!("  markers to add : {}", res.markers_created);
        println!("  units to mask  : {}", res.units_masked);
    } else {
        println!("  disabled now   : {}", res.apps_disabled);
        println!("  already off    : {}", res.apps_already_disabled);
        println!("  app failures   : {}", res.apps_failed);
        println!("  markers added  : {}", res.markers_created);
        println!("  units masked   : {}", res.units_masked);
        println!("  units stopped  : {}", res.units_stopped);
        println!("  stop failures  : {}", res.unit_stop_failures);
        println!("  flags removed  : {}", res.flags_removed);
        if let Some(rows) = res.db_disabled_rows_after {
            println!("  disabled rows  : {rows}");
        }
        if let Some(p) = &res.undo_log_tv_path {
            println!("  undo on TV     : {p}");
        }
        if let Some(p) = &res.undo_local_path {
            println!("  undo local     : {p}");
        }
        if let Some(p) = &res.report_tv_path {
            println!("  report on TV   : {p}");
        }
    }
    println!(
        "  root / cleanup : {} / {}",
        if res.root_authenticated {
            "verified"
        } else {
            "NOT VERIFIED"
        },
        if res.cleanup_ok { "clean" } else { "CHECK" }
    );
    if !res.summary_lines.is_empty() {
        println!("  summary:");
        for line in &res.summary_lines {
            println!("    {line}");
        }
    }
}

fn cmd_telemetry(config: &AppConfig, out: &Output, cmd: TelemetryCmd) -> Result<(), String> {
    match cmd {
        TelemetryCmd::Scan => {
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Scanning telemetry state as uid=0 (read-only)...");
            let (scan, proof) = perform_scan(&config.host, &req, &runtime, &mut log)?;
            if out.json {
                out.json(&scan)?;
            } else {
                println!(
                    "YKTVRoot telemetry scan — {} at {}",
                    scan.target, scan.scanned_at
                );
                println!(
                    "  root          : {} (cleanup={})",
                    if proof.authenticated_root {
                        "verified uid=0"
                    } else {
                        "NOT VERIFIED"
                    },
                    proof.cleanup.all_absent()
                );
                println!(
                    "  inventory     : {} packages, {} app rows, {} disabled",
                    scan.packages.len(),
                    scan.total_apps,
                    scan.disabled_count
                );
                println!(
                    "  markers       : {}/{} present",
                    scan.markers.values().filter(|v| **v).count(),
                    scan.markers.len()
                );
                println!(
                    "  unit masks    : {}/{} masked",
                    scan.units.iter().filter(|u| u.masked).count(),
                    scan.units.len()
                );
                println!(
                    "  autorun flags : {}/{} remaining",
                    scan.flags.values().filter(|v| **v).count(),
                    scan.flags.len()
                );
                let plan = plan_for_scan(&scan, &config.selected_groups());
                println!(
                    "  saved selection would match: {} packages, {} app IDs, {} markers, {} masks, {} flags",
                    plan.packages.len(),
                    plan.apps.len(),
                    plan.markers.len(),
                    plan.masks.len(),
                    plan.flags.len()
                );
            }
            Ok(())
        }
        TelemetryCmd::Apply {
            groups,
            all,
            dry_run,
            yes,
        } => {
            let selected = resolve_cli_groups(config, groups, all)?;
            if selected.is_empty() && !dry_run {
                return Err("no telemetry groups selected".to_string());
            }
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Step 1/2: scanning current telemetry state as uid=0...");
            let (scan, _proof) = perform_scan(&config.host, &req, &runtime, &mut log)?;
            let plan = plan_for_scan(&scan, &selected);
            if !out.json {
                println!("YKTVRoot telemetry plan");
                println!(
                    "  groups        : {}",
                    if selected.is_empty() {
                        "(none)".to_string()
                    } else {
                        selected.join(", ")
                    }
                );
                println!("  packages      : {}", plan.packages.len());
                println!("  app IDs       : {}", plan.apps.len());
                println!("  markers       : {}", plan.markers.len());
                println!("  unit masks    : {}", plan.masks.len());
                println!("  flags         : {}", plan.flags.len());
            }
            if !dry_run {
                let ok = confirm(
                    &format!(
                        "Apply {} groups ({} app IDs, {} markers, {} masks, {} flags) to {}?",
                        selected.len(),
                        plan.apps.len(),
                        plan.markers.len(),
                        plan.masks.len(),
                        plan.flags.len(),
                        config.host
                    ),
                    yes,
                )?;
                if !ok {
                    out.log("Cancelled.");
                    return Ok(());
                }
            }
            out.log(&format!(
                "Step 2/2: {} telemetry script as uid=0...",
                if dry_run {
                    "running dry-run"
                } else {
                    "applying"
                }
            ));
            let (result, proof) = perform_apply(
                &config.host,
                &req,
                &runtime,
                &scan,
                &selected,
                dry_run,
                &mut log,
            )?;
            if out.json {
                out.json(&result)?;
            } else {
                println!("YKTVRoot telemetry result");
                print_apply_result(&result);
                if !proof.cleanup.all_absent() {
                    println!("  warning: staging cleanup was not fully verified");
                }
            }
            if result.apps_failed > 0 || result.unit_stop_failures > 0 {
                return Err(format!(
                    "telemetry apply had {} app failures and {} unit stop failures",
                    result.apps_failed, result.unit_stop_failures
                ));
            }
            Ok(())
        }
        TelemetryCmd::Undo { file, list, yes } => {
            if list {
                let files = list_undos();
                if out.json {
                    out.json(
                        &files
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>(),
                    )?;
                } else if files.is_empty() {
                    println!("No local undo logs.");
                } else {
                    for f in files {
                        println!("{}", f.display());
                    }
                }
                return Ok(());
            }
            let path = match file {
                Some(p) => p,
                None => latest_undo()
                    .map(|(p, _)| p)
                    .ok_or_else(|| "no undo log given and no local undo logs exist".to_string())?,
            };
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let label = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "undo".to_string());
            if !confirm(
                &format!(
                    "Replay {} ({} lines) as uid=0?",
                    path.display(),
                    content.lines().count()
                ),
                yes,
            )? {
                out.log("Cancelled.");
                return Ok(());
            }
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Replaying undo log as uid=0...");
            let (result, proof) =
                perform_undo(&config.host, &req, &runtime, &content, &label, &mut log)?;
            if out.json {
                out.json(&result)?;
            } else {
                println!("YKTVRoot telemetry undo");
                println!(
                    "  restored      : {} ({} lines)",
                    path.display(),
                    content.lines().count()
                );
                if let Some(rows) = result.db_disabled_rows_after {
                    println!("  disabled rows : {rows} after undo");
                }
                println!(
                    "  root / cleanup: {} / {}",
                    if result.root_authenticated {
                        "verified"
                    } else {
                        "NOT VERIFIED"
                    },
                    if result.cleanup_ok { "clean" } else { "CHECK" }
                );
                if !proof.cleanup.all_absent() {
                    println!("  warning: staging cleanup was not fully verified");
                }
            }
            Ok(())
        }
    }
}

fn cmd_root(config: &AppConfig, out: &Output, cmd: RootCmd) -> Result<(), String> {
    let req = root_request(config)?;
    let runtime = runtime_for(config);
    match cmd {
        RootCmd::Exec { command } => {
            let command = command.join(" ");
            let mut log = |m: &str| out.log(m);
            let proof = perform_root_exec(&req, &runtime, &command, &mut log)?;
            if out.json {
                out.json(&proof)?;
            } else {
                println!("YKTVRoot root exec — {}", config.host);
                print_root_proof(&proof, true);
            }
            if !proof.authenticated_root {
                return Err("uid=0 was not verified".to_string());
            }
            Ok(())
        }
        RootCmd::Shell => {
            println!(
                "YKTVRoot root shell — each command acquires uid=0 via archive-root and cleans up."
            );
            println!("Type 'exit' or 'quit' to leave. Commands take ~4–15s each.");
            let mut log = |m: &str| out.log(m);
            loop {
                print!("root@{}:~# ", config.host);
                std::io::stdout().flush().map_err(|e| e.to_string())?;
                let mut line = String::new();
                let n = std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                let command = line.trim();
                if command.is_empty() {
                    continue;
                }
                if matches!(command, "exit" | "quit") {
                    break;
                }
                match perform_root_exec(&req, &runtime, command, &mut log) {
                    Ok(proof) => {
                        print_root_proof(&proof, true);
                        if !proof.authenticated_root {
                            eprintln!("warning: uid=0 was not verified for this command");
                        }
                    }
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            Ok(())
        }
    }
}

fn print_wgt_info(info: &tvhome::WgtInfo) {
    println!("  name          : {}", info.name.as_deref().unwrap_or("—"));
    println!(
        "  version       : {}",
        info.version.as_deref().unwrap_or("—")
    );
    println!(
        "  package       : {}",
        info.package_id.as_deref().unwrap_or("—")
    );
    println!(
        "  application   : {}",
        info.app_id.as_deref().unwrap_or("—")
    );
    println!(
        "  required Tizen: {}",
        info.required_version.as_deref().unwrap_or("—")
    );
    println!(
        "  signed        : {}",
        if info.signed {
            "yes"
        } else {
            "NO (TV will likely reject it)"
        }
    );
    println!(
        "  size          : {} bytes ({} zip entries)",
        info.size_bytes, info.entry_count
    );
    println!("  sha256        : {}", info.sha256);
    if let Some(err) = &info.error {
        println!("  error         : {err}");
    }
}

fn cmd_home(config: &AppConfig, out: &Output, cmd: HomeCmd) -> Result<(), String> {
    match cmd {
        HomeCmd::Inspect { file } => {
            let info = tvhome::inspect_wgt(&file)?;
            if out.json {
                out.json(&info)?;
            } else {
                println!("YKTVRoot WGT inspect — {}", file.display());
                print_wgt_info(&info);
            }
            if info.error.is_some() {
                return Err(format!("invalid WGT: {}", info.error.unwrap_or_default()));
            }
            Ok(())
        }
        HomeCmd::Sign { file, output } => {
            let template = if !config.sign_command.trim().is_empty() {
                config.sign_command.trim().to_string()
            } else {
                tvhome::detect_sign_command().ok_or_else(|| {
                    "no WGT signer configured; set sign_command in ~/.config/yktvroot/config.toml or pass YKTVROOT_SIGN_COMMAND"
                        .to_string()
                })?
            };
            let mut log = |m: &str| out.log(m);
            let (info, path) = tvhome::sign_wgt(&template, &file, output, &mut log)?;
            if out.json {
                out.json(&info)?;
            } else {
                println!("YKTVRoot WGT signed — {}", path.display());
                print_wgt_info(&info);
            }
            Ok(())
        }
        HomeCmd::ProvisionCerts => {
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            let msg = tvhome::provision_signer_from_tv(&req, &runtime, &mut log)?;
            out.log(&msg);
            if out.json {
                let mut map = std::collections::BTreeMap::new();
                map.insert(
                    "cert_path",
                    tvhome::private_cert_path().display().to_string(),
                );
                map.insert("ready", "true".to_string());
                out.json(&map)?;
            } else {
                println!(
                    "YKTVRoot signer provisioning: {msg}\n  cert bundle: {}",
                    tvhome::private_cert_path().display()
                );
            }
            Ok(())
        }
        HomeCmd::Scan => {
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Scanning Home & Apps state as uid=0 (read-only)...");
            let (state, proof) = perform_home_scan(&config.host, &req, &runtime, &mut log)?;
            if out.json {
                out.json(&state)?;
            } else {
                println!(
                    "YKTVRoot Home & Apps — {} at {}",
                    state.target, state.scanned_at
                );
                println!(
                    "  root / cleanup: {} / {}",
                    if proof.authenticated_root {
                        "verified uid=0"
                    } else {
                        "NOT VERIFIED"
                    },
                    proof.cleanup.all_absent()
                );
                println!(
                    "  native Home   : {}",
                    state.home_op.as_deref().unwrap_or("—")
                );
                println!(
                    "  Home app      : {}",
                    state
                        .current_home_app()
                        .map(|a| format!("{} ({})", a.name, a.app_id))
                        .unwrap_or_else(|| "—".to_string())
                );
                println!(
                    "  buxton home   : system={} user={}",
                    state.home_appid_system.as_deref().unwrap_or("—"),
                    state.home_appid_user.as_deref().unwrap_or("—")
                );
                println!(
                    "  buxton startup: system={} user={}",
                    state.startup_appid_system.as_deref().unwrap_or("—"),
                    state.startup_appid_user.as_deref().unwrap_or("—")
                );
                println!(
                    "  boot backup   : {}",
                    state.booting_appid_backup.as_deref().unwrap_or("—")
                );
                println!(
                    "  foreground    : {}",
                    state.foreground_appid.as_deref().unwrap_or("—")
                );
                println!("  packages      : {} total", state.packages.len());
                println!("  widgets (wgt) :");
                for p in state.wgt_packages() {
                    println!("    {:<24} v{:<12} {}", p.id, p.version, p.name);
                    for a in state
                        .apps
                        .iter()
                        .filter(|a| a.app_id.starts_with(&format!("{}.", p.id)))
                    {
                        println!("      app: {} ({})", a.app_id, a.name);
                    }
                }
                println!("  launchable apps: {}", state.apps.len());
            }
            Ok(())
        }
        HomeCmd::Install { file, yes } => {
            let info = tvhome::inspect_wgt(&file)?;
            if let Some(err) = &info.error {
                return Err(format!("invalid WGT: {err}"));
            }
            if !out.json {
                println!("YKTVRoot WGT install — {}", file.display());
                print_wgt_info(&info);
            }
            if !info.signed {
                out.log("warning: WGT has no signature files; the TV will likely reject install");
            }
            let ok = confirm(
                &format!(
                    "Install {} ({}) on {} with pkgcmd --global?",
                    info.app_id.as_deref().unwrap_or("?"),
                    info.package_id.as_deref().unwrap_or("?"),
                    config.host
                ),
                yes,
            )?;
            if !ok {
                out.log("Cancelled.");
                return Ok(());
            }
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Uploading WGT into staging and installing as uid=0...");
            let (res, proof) = perform_install_wgt(&config.host, &req, &runtime, &file, &mut log)?;
            if out.json {
                out.json(&res)?;
            } else {
                println!("YKTVRoot WGT install result");
                println!("  package / app : {} / {}", res.package_id, res.app_id);
                println!("  pkgcmd rc     : {:?}", res.pkgcmd_rc);
                println!(
                    "  package found : {} (verified={})",
                    res.pkg_found, res.verified
                );
                println!("  app found     : {}", res.app_found);
                println!(
                    "  cleanup       : {}",
                    if proof.cleanup.all_absent() {
                        "clean"
                    } else {
                        "CHECK"
                    }
                );
                if !res.verified || !proof.cleanup.all_absent() {
                    println!("  --- raw output ---");
                    println!("{}", res.raw_output);
                }
            }
            if !res.verified {
                return Err("WGT did not verify as installed (package manager may be busy or rejected the signature)".to_string());
            }
            if !proof.cleanup.all_absent() {
                return Err("WGT verified but staging cleanup was not fully verified".to_string());
            }
            Ok(())
        }
        HomeCmd::Set {
            app_id,
            no_startup,
            yes,
        } => {
            let set_startup = !no_startup;
            if !confirm(
                &format!(
                    "Change TV Home on {} to {}{}?",
                    config.host,
                    app_id,
                    if set_startup {
                        " and set it as the startup app"
                    } else {
                        " (leave startup unchanged)"
                    }
                ),
                yes,
            )? {
                out.log("Cancelled.");
                return Ok(());
            }
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            out.log("Setting native Home operation and buxton keys as uid=0...");
            let (res, proof) =
                perform_set_home(&config.host, &req, &runtime, &app_id, set_startup, &mut log)?;
            if out.json {
                out.json(&res)?;
            } else {
                println!("YKTVRoot Home change");
                println!("  target         : {}", res.target_app);
                println!(
                    "  before -> after: {} -> {}",
                    res.home_op_before.as_deref().unwrap_or("—"),
                    res.home_op_after.as_deref().unwrap_or("—")
                );
                println!(
                    "  home buxton    : system={} user={}",
                    res.home_appid_system.as_deref().unwrap_or("—"),
                    res.home_appid_user.as_deref().unwrap_or("—")
                );
                println!(
                    "  startup buxton : system={} user={}",
                    res.startup_appid_system.as_deref().unwrap_or("—"),
                    res.startup_appid_user.as_deref().unwrap_or("—")
                );
                println!(
                    "  boot backup    : {}",
                    res.booting_appid_backup.as_deref().unwrap_or("—")
                );
                println!(
                    "  success        : {} (cleanup={})",
                    res.success,
                    proof.cleanup.all_absent()
                );
                if !res.success {
                    println!("  --- raw output ---");
                    println!("{}", res.raw_output);
                }
            }
            if !res.success || !proof.cleanup.all_absent() {
                return Err("Home change did not fully verify".to_string());
            }
            Ok(())
        }
        HomeCmd::Launch { app_id } => {
            let req = root_request(config)?;
            let runtime = runtime_for(config);
            let mut log = |m: &str| out.log(m);
            let (res, proof) = perform_launch_app(&config.host, &req, &runtime, &app_id, &mut log)?;
            if out.json {
                out.json(&res)?;
            } else {
                println!("YKTVRoot launch app — {}", app_id);
                println!("  launch rc      : {:?}", res.launch_rc);
                println!(
                    "  foreground     : {}",
                    res.foreground_appid.as_deref().unwrap_or("—")
                );
                println!(
                    "  cleanup        : {}",
                    if proof.cleanup.all_absent() {
                        "clean"
                    } else {
                        "CHECK"
                    }
                );
            }
            if res.launch_rc != Some(0) {
                return Err("app_launcher did not report rc=0".to_string());
            }
            Ok(())
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let config = effective_config(&cli);
    let out = Output { json: cli.json };
    let is_gui = cli.gui || cli.command.is_none();
    if is_gui {
        return app::run_gui(config, cli.page.as_deref());
    }
    let command = cli.command.unwrap();
    match command {
        Command::Discover { range } => {
            let mut log = |m: &str| out.log(m);
            let report = discover_tvs(range.as_deref(), config.request_timeout_ms, &mut log)?;
            if out.json {
                out.json(&report)?;
            } else {
                println!("YKTVRoot discovery — {}", report.scanned_at);
                println!("  ranges scanned : {}", report.ranges.join(", "));
                println!("  hosts scanned  : {}", report.scanned_hosts);
                println!("  TVs found      : {}", report.found.len());
                for tv in &report.found {
                    println!(
                        "  - {} ({}) · {} · power={} · devMode={} · devIP={}",
                        tv.ip,
                        tv.display_title(),
                        if tv.os.is_empty() { "?" } else { &tv.os },
                        if tv.power_state.is_empty() {
                            "?"
                        } else {
                            &tv.power_state
                        },
                        tv.developer_mode.as_deref().unwrap_or("?"),
                        tv.developer_ip.as_deref().unwrap_or("?")
                    );
                }
                for note in &report.notes {
                    println!("  note: {note}");
                }
                if report.found.len() > 1 {
                    println!("  next: pass --host <ip> to probe/exploit/telemetry commands, or select it in the desktop UI.");
                }
            }
            Ok(())
        }
        Command::Doctor => {
            let report = detect_system(&config);
            if out.json {
                out.json(&report)?;
            } else {
                println!(
                    "YKTVRoot doctor — {} {} ({})",
                    report.os_name, report.os_version, report.arch
                );
                println!("  required tools ready: {}", report.ready_to_root);
                println!("  widget signing ready: {}", report.ready_to_sign);
                if !report.scan_ranges.is_empty() {
                    println!("  local scan ranges   : {}", report.scan_ranges.join(", "));
                }
                for c in &report.checks {
                    println!(
                        "  [{}] {} ({}{})",
                        c.status,
                        c.title,
                        if c.required { "required" } else { "optional" },
                        if c.bundled { ", bundled" } else { "" }
                    );
                    if !c.detected.is_empty() {
                        println!("      detected: {}", c.detected);
                    }
                    println!("      why: {}", c.why);
                    if !c.ok || c.bundled {
                        if !c.hint.label.is_empty() {
                            println!("      action: {}", c.hint.label);
                        }
                        if !c.hint.detail.is_empty() {
                            println!("      detail: {}", c.hint.detail);
                        }
                        for cmd in &c.hint.commands {
                            println!("      $ {cmd}");
                        }
                        if let Some(url) = &c.hint.url {
                            println!("      url: {url}");
                        }
                    }
                }
                println!("  On the TV:");
                for (i, step) in report.tv_steps.iter().enumerate() {
                    println!("    {}. {}", i + 1, step);
                }
            }
            Ok(())
        }
        Command::Probe => {
            if config.host.trim().is_empty() {
                return Err("No target TV selected. Run `yktvroot discover` first, then pass --host <ip> (or set host in ~/.config/yktvroot/config.toml).".to_string());
            }
            let profiles = load_profiles();
            let mut log = |m: &str| out.log(m);
            let report = perform_probe(&config, &profiles, &mut log);
            if out.json {
                out.json(&report)?;
            } else {
                print_probe(&report);
            }
            Ok(())
        }
        Command::Exploit { command } => {
            let req = root_request(&config)?;
            let runtime = runtime_for(&config);
            let mut log = |m: &str| out.log(m);
            out.log("Running archive-root exploit...");
            let proof = perform_root_exec(&req, &runtime, &command, &mut log)?;
            if out.json {
                out.json(&proof)?;
            } else {
                println!("YKTVRoot exploit — {}", config.host);
                print_root_proof(&proof, true);
            }
            if !proof.authenticated_root {
                return Err("uid=0 was not verified".to_string());
            }
            if !proof.cleanup.all_absent() {
                return Err("root verified but staging cleanup was not fully verified".to_string());
            }
            Ok(())
        }
        Command::Telemetry { cmd } => cmd_telemetry(&config, &out, cmd),
        Command::Root { cmd } => cmd_root(&config, &out, cmd),
        Command::Home { cmd } => cmd_home(&config, &out, cmd),
        Command::Profiles => {
            let profiles = load_profiles();
            if out.json {
                out.json(&profiles)?;
            } else {
                for p in profiles {
                    let methods = p
                        .effective_methods()
                        .iter()
                        .map(|m| format!("{}@{} (p{})", m.id, m.runtime, m.priority))
                        .collect::<Vec<_>>()
                        .join(" -> ");
                    println!("{:<28} {:<12} methods: {}", p.id, p.status.label(), methods);
                    if !p.firmware_contains.is_empty() {
                        println!("  firmware filter: {}", p.firmware_contains.join(" | "));
                    }
                    println!("  {} — {}", p.name, p.notes);
                }
            }
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
