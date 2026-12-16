use crate::config::{
    build_method_choices, discover_sdb, find_on_path, resolve_profile, AppConfig, EMBEDDED_PAYLOAD,
    EMBEDDED_PAYLOAD_SHA256,
};
use crate::http::http_get;
use crate::model::{CheckItem, DeviceInfo, DeviceProfile, PortInfo, ProbeReport, ProfileStatus};
use crate::sdb::SdbClient;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const PROBE_PORTS: &[(u16, &str)] = &[
    (4000, "AirPlay / remote"),
    (7000, "AirPlay"),
    (7443, "Widevine TLS"),
    (8001, "Tizen REST / device API"),
    (8002, "Samsung WS remote"),
    (8008, "Cast HTTP"),
    (8009, "Cast v2"),
    (8080, "DIAL / web server"),
    (8187, "AllShare UPnP"),
    (9197, "DLNA RenderingControl"),
    (15500, "unknown service"),
    (26101, "SDB daemon"),
    (37221, "unknown service"),
    (41459, "unknown HTTP"),
];

pub fn port_service(port: u16) -> &'static str {
    PROBE_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, s)| *s)
        .unwrap_or("unknown")
}

fn scan_ports(host: &str, timeout_ms: u64) -> Vec<PortInfo> {
    let timeout = Duration::from_millis(timeout_ms.clamp(150, 3000));
    let (tx, rx) = mpsc::channel();
    let ports: Vec<(u16, &'static str)> = PROBE_PORTS.to_vec();
    for (port, service) in ports {
        let tx = tx.clone();
        let host = host.to_string();
        thread::spawn(move || {
            let started = Instant::now();
            let mut open = false;
            if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
                for addr in addrs {
                    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                        open = true;
                        break;
                    }
                }
            }
            let _ = tx.send(PortInfo {
                port,
                open,
                service: service.to_string(),
                latency_ms: started.elapsed().as_millis() as u64,
            });
        });
    }
    drop(tx);
    let mut out: Vec<PortInfo> = rx.into_iter().collect();
    out.sort_by_key(|p| p.port);
    out
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn run_probe(
    config: &AppConfig,
    profiles: &[DeviceProfile],
    log: &mut dyn FnMut(&str),
) -> ProbeReport {
    let host = config.host.trim().to_string();
    let host_ip = config.resolved_host_ip();
    let timeout_ms = config.request_timeout_ms.max(400);
    log(&format!(
        "Probing Samsung/Tizen device at {host}:{}...",
        config.api_port
    ));
    log(&format!("Host LAN address for callbacks: {host_ip}"));

    let mut checks: Vec<CheckItem> = Vec::new();
    let mut raw_device_json = None;
    let mut device = None;
    let mut device_error = None;
    let mut device_online = false;

    match http_get(&host, config.api_port, "/api/v2/", timeout_ms) {
        Ok(resp) if resp.status == 200 => {
            match serde_json::from_str::<serde_json::Value>(&resp.body) {
                Ok(value) => {
                    let info = DeviceInfo::from_api_json(&value);
                    let title = format!("{} · {}", info.display_name(), info.display_model());
                    checks.push(CheckItem::pass(
                        "Tizen device API reachable",
                        format!("{title} at http://{host}:{}/api/v2/", config.api_port),
                    ));
                    if info.is_tizen() {
                        checks.push(CheckItem::pass(
                            "Tizen operating system",
                            format!("OS={}", info.os.as_deref().unwrap_or("unknown")),
                        ));
                    } else {
                        checks.push(CheckItem::warn(
                            "Operating system is not Tizen",
                            format!(
                            "API reported OS={}. The archive-root profile expects Samsung Tizen.",
                            info.os.as_deref().unwrap_or("missing")
                        ),
                        ));
                    }
                    if info.is_on() {
                        checks.push(CheckItem::pass(
                            "TV is powered on",
                            format!("PowerState={}", info.power_state.as_deref().unwrap_or("?")),
                        ));
                    } else {
                        checks.push(CheckItem::warn(
                            "TV is not in the 'on' state",
                            format!(
                                "PowerState={}. Wake the TV before running the exploit.",
                                info.power_state.as_deref().unwrap_or("unknown")
                            ),
                        ));
                    }
                    device_online = true;
                    raw_device_json = Some(value);
                    device = Some(info);
                }
                Err(e) => {
                    device_error = Some(format!("device API returned invalid JSON: {e}"));
                    checks.push(CheckItem::fail("Device API JSON invalid", e.to_string()));
                }
            }
        }
        Ok(resp) => {
            let msg = format!("HTTP {} from /api/v2/", resp.status);
            device_error = Some(msg.clone());
            checks.push(CheckItem::fail("Device API unavailable", msg));
        }
        Err(e) => {
            device_error = Some(e.clone());
            checks.push(CheckItem::fail(
                "TV device API unreachable",
                format!("{e}. Confirm the TV is on and the IP is correct."),
            ));
        }
    }

    if let Some(info) = &device {
        if info.developer_mode_enabled() {
            checks.push(CheckItem::pass(
                "Developer Mode is enabled",
                "developerMode=1 on the TV.",
            ));
        } else {
            checks.push(CheckItem::fail(
                "Developer Mode is disabled",
                "Enable Developer Mode on the TV (Apps -> App Settings -> 12345) and power-cycle it.",
            ));
        }
        let dev_ip = info.developer_ip.as_deref().unwrap_or("(missing)");
        if dev_ip == host_ip {
            checks.push(CheckItem::pass(
                "Developer Host PC IP matches this host",
                format!("developerIP={dev_ip}"),
            ));
        } else {
            checks.push(CheckItem::fail(
                "Host PC IP mismatch",
                format!(
                    "TV has developerIP={dev_ip}, but this host routes to the TV as {host_ip}. Set Host PC IP to {host_ip}, then fully power-cycle the TV."
                ),
            ));
        }
    }

    log("Scanning TCP ports...");
    let ports = scan_ports(&host, timeout_ms);
    let open_count = ports.iter().filter(|p| p.open).count();
    let open_list = ports
        .iter()
        .filter(|p| p.open)
        .map(|p| format!("{} ({})", p.port, p.service))
        .collect::<Vec<_>>()
        .join(", ");
    checks.push(CheckItem::info(
        "Open TCP ports",
        format!(
            "{open_count} open: {}",
            if open_list.is_empty() {
                "none".to_string()
            } else {
                open_list
            }
        ),
    ));
    let sdb_port_open = ports.iter().any(|p| p.port == config.sdb_port && p.open);
    if sdb_port_open {
        checks.push(CheckItem::pass(
            "SDB TCP port is open",
            format!("TCP/{} accepts connections", config.sdb_port),
        ));
    } else {
        checks.push(CheckItem::fail(
            "SDB TCP port is closed",
            format!(
                "TCP/{} is not accepting connections. Check Developer Mode and that the TV is on.",
                config.sdb_port
            ),
        ));
    }

    let (profile, profile_reason) = resolve_profile(config, profiles, device.as_ref());
    let methods = build_method_choices(config, profiles, device.as_ref());
    if methods.is_empty() {
        checks.push(CheckItem::fail(
            "No root methods available",
            "No matching profile provides a root method for this target.",
        ));
    } else {
        let plan = methods
            .iter()
            .map(|m| format!("{}@{} [{}]", m.id, m.runtime, m.profile_status.label()))
            .collect::<Vec<_>>()
            .join(" -> ");
        let has_implemented = methods.iter().any(|m| m.id == "archive-root");
        if has_implemented {
            checks.push(CheckItem::pass(
                "Root method plan",
                format!("Tries in order: {plan}"),
            ));
        } else {
            checks.push(CheckItem::fail(
                "Root method plan has no implemented backend",
                format!("Planned methods: {plan}"),
            ));
        }
    }
    if let Some(p) = profile {
        match p.status {
            ProfileStatus::Verified => checks.push(CheckItem::pass(
                "Profile matched (verified)",
                format!("{} — {profile_reason}", p.name),
            )),
            ProfileStatus::Compatible => checks.push(CheckItem::pass(
                "Profile matched (compatible)",
                format!("{} — {profile_reason}", p.name),
            )),
            ProfileStatus::Experimental => checks.push(CheckItem::warn(
                "Profile matched (experimental)",
                format!(
                    "{} — {profile_reason} Verify the root proof before relying on it.",
                    p.name
                ),
            )),
        }
    } else {
        checks.push(CheckItem::fail(
            "No compatible profile",
            profile_reason.clone(),
        ));
    }

    let sdb_candidate = if config.sdb_path.trim().is_empty() {
        discover_sdb(config)
    } else {
        let p = std::path::PathBuf::from(config.sdb_path.trim());
        if p.is_file() {
            Some(p)
        } else {
            discover_sdb(config)
        }
    };
    let mut sdb_state = None;
    if let Some(sdb_path) = &sdb_candidate {
        checks.push(CheckItem::pass(
            "SDB binary found",
            sdb_path.display().to_string(),
        ));
        if device_online {
            log("Checking SDB connection...");
            let sdb = SdbClient::new(
                sdb_path,
                &host,
                config.sdb_port,
                Duration::from_millis(timeout_ms),
            );
            match sdb.ensure_ready() {
                Ok(state) => {
                    sdb_state = Some(state);
                    checks.push(CheckItem::pass(
                        "SDB shell reachable",
                        format!("{} is listed as 'device' by sdb devices", sdb.serial()),
                    ));
                }
                Err(e) => {
                    sdb_state = Some("not-ready".to_string());
                    checks.push(CheckItem::fail("SDB connection failed", e));
                }
            }
        } else {
            checks.push(CheckItem::warn(
                "SDB check skipped",
                "Device API is offline, so SDB was not attempted.",
            ));
        }
    } else {
        checks.push(CheckItem::fail(
            "SDB binary not found",
            "Set the SDB path in Settings or install Samsung SDB / Tizen Studio.",
        ));
    }

    if let Some(openssl) = find_on_path("openssl") {
        checks.push(CheckItem::pass(
            "OpenSSL available",
            openssl.display().to_string(),
        ));
    } else {
        checks.push(CheckItem::fail(
            "OpenSSL not found on PATH",
            "archive-root needs openssl to generate the ephemeral RSA key and sign the tar.gz.",
        ));
    }

    let (payload_source, payload_sha256, payload_ok, payload_detail) =
        match config.payload_path_opt() {
            Some(path) => match fs::read(&path) {
                Ok(bytes) if bytes.starts_with(b"MZ") => (
                    path.display().to_string(),
                    hex_sha256(&bytes),
                    true,
                    format!("Override payload: {} bytes", bytes.len()),
                ),
                Ok(bytes) => (
                    path.display().to_string(),
                    hex_sha256(&bytes),
                    false,
                    format!(
                        "Override payload is {} bytes but is not a PE/DLL (missing MZ)",
                        bytes.len()
                    ),
                ),
                Err(e) => (
                    path.display().to_string(),
                    "unavailable".to_string(),
                    false,
                    format!("Cannot read override payload: {e}"),
                ),
            },
            None => (
                "embedded SamsungTvArchiveRoot.dll (Unlicense)".to_string(),
                EMBEDDED_PAYLOAD_SHA256.to_string(),
                EMBEDDED_PAYLOAD.starts_with(b"MZ"),
                format!("Embedded payload: {} bytes", EMBEDDED_PAYLOAD.len()),
            ),
        };
    if payload_ok {
        checks.push(CheckItem::pass(
            "Archive-root payload ready",
            payload_detail,
        ));
    } else {
        checks.push(CheckItem::fail(
            "Archive-root payload invalid",
            payload_detail,
        ));
    }

    let ready_to_exploit = device_online
        && device.as_ref().map(|d| d.is_tizen()).unwrap_or(false)
        && device
            .as_ref()
            .map(|d| d.developer_mode_enabled())
            .unwrap_or(false)
        && device
            .as_ref()
            .and_then(|d| d.developer_ip.as_deref())
            .map(|ip| ip == host_ip)
            .unwrap_or(false)
        && sdb_port_open
        && sdb_state.as_deref() == Some("device")
        && find_on_path("openssl").is_some()
        && payload_ok
        && profile.is_some()
        && methods.iter().any(|m| m.id == "archive-root")
        && device.as_ref().map(|d| d.is_on()).unwrap_or(false);

    if ready_to_exploit {
        log("Probe complete: target is ready for exploit.");
    } else {
        log("Probe complete: blockers found — resolve the failed checks first.");
    }

    ProbeReport {
        target: host,
        host_ip,
        probed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        device_online,
        device,
        device_error,
        raw_device_json,
        ports,
        profile_id: profile.map(|p| p.id.clone()),
        profile_name: profile.map(|p| p.name.clone()),
        profile_status: profile.map(|p| p.status),
        profile_reason,
        methods,
        checks,
        ready_to_exploit,
        sdb_path: sdb_candidate.map(|p| p.display().to_string()),
        sdb_state,
        payload_source,
        payload_sha256,
    }
}

pub fn socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    (host, port).to_socket_addrs().ok()?.next()
}
