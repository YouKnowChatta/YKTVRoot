use crate::http::http_get;
use crate::model::DeviceInfo;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const SAMSUNG_API_PORT: u16 = 8001;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiscoveredTv {
    pub ip: String,
    pub name: String,
    pub model_name: String,
    pub model: String,
    pub os: String,
    pub power_state: String,
    pub developer_mode: Option<String>,
    pub developer_ip: Option<String>,
    pub firmware_version: Option<String>,
    pub wifi_mac: Option<String>,
}

impl DiscoveredTv {
    pub fn display_title(&self) -> String {
        format!("{} · {}", self.name, self.model_name)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub scanned_at: String,
    pub ranges: Vec<String>,
    pub scanned_hosts: usize,
    pub found: Vec<DiscoveredTv>,
    pub notes: Vec<String>,
}

fn mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

pub fn hosts_for_range(range: &str) -> Result<(String, Vec<Ipv4Addr>), String> {
    let text = range.trim();
    if text.is_empty() {
        return Err("empty range".to_string());
    }
    let (ip_part, prefix_part) = match text.split_once('/') {
        Some((ip, p)) => (ip.trim(), Some(p.trim())),
        None => (text, None),
    };
    let ip: Ipv4Addr = ip_part
        .parse()
        .map_err(|_| format!("'{range}' is not a valid IPv4 address or CIDR range"))?;
    if !(ip.is_private() || ip.is_link_local()) {
        return Err(format!(
            "{range} is not a private/local IPv4 range; TV discovery only scans local networks"
        ));
    }
    if prefix_part.is_none() {
        return Ok((format!("{ip}/32"), vec![ip]));
    }
    let prefix: u8 = prefix_part
        .unwrap()
        .parse()
        .map_err(|_| format!("invalid CIDR prefix in '{range}'"))?;
    if !(24..=32).contains(&prefix) {
        return Err(format!(
            "range '{range}' is too large or invalid; use a /24 or smaller range (up to 254 hosts)"
        ));
    }
    let mask = mask_u32(prefix);
    let base = u32::from(ip) & mask;
    let broadcast = base | !mask;
    let mut hosts = Vec::new();
    if prefix == 32 {
        hosts.push(ip);
    } else if prefix == 31 {
        hosts.push(Ipv4Addr::from(base));
        hosts.push(Ipv4Addr::from(broadcast));
    } else {
        for value in (base + 1)..broadcast {
            hosts.push(Ipv4Addr::from(value));
        }
    }
    Ok((format!("{}/{}", Ipv4Addr::from(base), prefix), hosts))
}

fn is_virtual_interface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "docker",
        "br-",
        "veth",
        "virbr",
        "tailscale",
        "tun",
        "tap",
        "wg",
        "podman",
        "cni",
        "flannel",
        "zt",
        "vmnet",
        "vboxnet",
        "utun",
        "awdl",
        "llw",
        "bridge",
    ]
    .iter()
    .any(|prefix| n.starts_with(prefix))
}

pub fn local_scan_ranges() -> (Vec<String>, Vec<String>) {
    let mut ranges = BTreeSet::new();
    let mut notes = Vec::new();
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return (
            Vec::new(),
            vec!["could not enumerate network interfaces".to_string()],
        );
    };
    for iface in interfaces {
        if iface.is_loopback() || iface.is_link_local() || is_virtual_interface(&iface.name) {
            continue;
        }
        let if_addrs::IfAddr::V4(v4) = iface.addr else {
            continue;
        };
        if !v4.ip.is_private() {
            continue;
        }
        let prefix = if v4.prefixlen >= 24 && v4.prefixlen <= 30 {
            v4.prefixlen
        } else if v4.prefixlen < 24 {
            let octets = v4.ip.octets();
            let base = Ipv4Addr::new(octets[0], octets[1], octets[2], 0);
            let cidr = format!("{base}/24");
            if ranges.insert(cidr.clone()) {
                notes.push(format!(
                    "{} has a broad /{} network; scanning only {cidr} for speed",
                    iface.name, v4.prefixlen
                ));
            }
            continue;
        } else {
            continue;
        };
        let mask = mask_u32(prefix);
        let base = Ipv4Addr::from(u32::from(v4.ip) & mask);
        ranges.insert(format!("{base}/{prefix}"));
    }
    (ranges.into_iter().collect(), notes)
}

fn tcp_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout).is_ok()
}

fn probe_host(ip: Ipv4Addr, timeout_ms: u64) -> Option<DiscoveredTv> {
    let connect_timeout = Duration::from_millis((timeout_ms / 3).clamp(180, 500));
    if !tcp_open(ip, SAMSUNG_API_PORT, connect_timeout) {
        return None;
    }
    let resp = http_get(
        &ip.to_string(),
        SAMSUNG_API_PORT,
        "/api/v2/",
        timeout_ms.max(700),
    )
    .ok()?;
    if resp.status != 200 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(&resp.body).ok()?;
    let info = DeviceInfo::from_api_json(&value);
    let type_str = value
        .get("device")
        .and_then(|d| d.get("type"))
        .and_then(|v| v.as_str())
        .or_else(|| value.get("type").and_then(|v| v.as_str()))
        .unwrap_or("");
    if !info.is_tizen() && !type_str.to_ascii_lowercase().contains("samsung") {
        return None;
    }
    Some(DiscoveredTv {
        ip: ip.to_string(),
        name: info.display_name().to_string(),
        model_name: info.display_model().to_string(),
        model: info.model.unwrap_or_default(),
        os: info.os.unwrap_or_default(),
        power_state: info.power_state.unwrap_or_default(),
        developer_mode: info.developer_mode,
        developer_ip: info.developer_ip,
        firmware_version: info.firmware_version,
        wifi_mac: info.wifi_mac,
    })
}

pub fn discover_tvs(
    range_override: Option<&str>,
    timeout_ms: u64,
    log: &mut dyn FnMut(&str),
) -> Result<DiscoveryReport, String> {
    let started = Instant::now();
    let timeout_ms = timeout_ms.clamp(300, 3000);
    let mut hosts: Vec<Ipv4Addr> = Vec::new();
    let mut ranges = Vec::new();
    let mut notes = Vec::new();
    if let Some(custom) = range_override.map(str::trim).filter(|s| !s.is_empty()) {
        let (cidr, list) = hosts_for_range(custom)?;
        ranges.push(cidr);
        hosts.extend(list);
    } else {
        let (auto_ranges, auto_notes) = local_scan_ranges();
        notes.extend(auto_notes);
        if auto_ranges.is_empty() {
            return Err(
                "No private IPv4 LAN interface was found. Enter your TV's IP or a range like 192.168.1.0/24."
                    .to_string(),
            );
        }
        for cidr in auto_ranges {
            if let Ok((canon, list)) = hosts_for_range(&cidr) {
                ranges.push(canon);
                hosts.extend(list);
            }
        }
    }
    hosts.sort_by_key(|ip| u32::from(*ip));
    hosts.dedup();
    if hosts.is_empty() {
        return Err("The selected range contains no hosts to scan.".to_string());
    }
    log(&format!(
        "Scanning {} host(s) on {} for Samsung Tizen TV API (:8001)...",
        hosts.len(),
        ranges.join(", ")
    ));
    let total = hosts.len();
    let queue = Arc::new(Mutex::new(VecDeque::from(hosts)));
    let (tx, rx) = mpsc::channel::<DiscoveredTv>();
    let workers = total.clamp(1, 48);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let queue = queue.clone();
        let tx = tx.clone();
        handles.push(thread::spawn(move || loop {
            let ip = {
                let Ok(mut guard) = queue.lock() else {
                    break;
                };
                guard.pop_front()
            };
            let Some(ip) = ip else { break };
            if let Some(tv) = probe_host(ip, timeout_ms) {
                let _ = tx.send(tv);
            }
        }));
    }
    drop(tx);
    let mut found: Vec<DiscoveredTv> = Vec::new();
    while let Ok(tv) = rx.recv() {
        log(&format!("Found {} at {}", tv.display_title(), tv.ip));
        found.push(tv);
    }
    for handle in handles {
        let _ = handle.join();
    }
    found.sort_by_key(|tv| tv.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX));
    log(&format!(
        "Discovery finished in {:.1}s: {} TV(s) found across {} scanned host(s).",
        started.elapsed().as_secs_f64(),
        found.len(),
        total
    ));
    Ok(DiscoveryReport {
        scanned_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        ranges,
        scanned_hosts: total,
        found,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_expands_private_range() {
        let (cidr, hosts) = hosts_for_range("192.168.1.0/24").unwrap();
        assert_eq!(cidr, "192.168.1.0/24");
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 168, 1, 254));
    }

    #[test]
    fn single_ip_and_small_ranges() {
        let (cidr, hosts) = hosts_for_range("192.168.1.50").unwrap();
        assert_eq!(cidr, "192.168.1.50/32");
        assert_eq!(hosts, vec![Ipv4Addr::new(192, 168, 1, 50)]);
        let (_, hosts) = hosts_for_range("10.0.0.0/29").unwrap();
        assert_eq!(hosts.len(), 6);
    }

    #[test]
    fn rejects_public_and_large_ranges() {
        assert!(hosts_for_range("8.8.8.0/24").is_err());
        assert!(hosts_for_range("10.0.0.0/16").is_err());
        assert!(hosts_for_range("not-an-ip").is_err());
    }
}
