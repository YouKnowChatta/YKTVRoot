use crate::archive_root::{archive_root_exec, RootRequest};
use crate::model::RootProof;
use serde::{Deserialize, Serialize};
use std::net::{SocketAddrV4, UdpSocket};

#[derive(Clone, Copy, Debug)]
pub struct RemoteKey {
    pub id: &'static str,
    pub label: &'static str,
    pub keysym: &'static str,
}

pub const KEYS: &[RemoteKey] = &[
    RemoteKey {
        id: "up",
        label: "Up",
        keysym: "Up",
    },
    RemoteKey {
        id: "down",
        label: "Down",
        keysym: "Down",
    },
    RemoteKey {
        id: "left",
        label: "Left",
        keysym: "Left",
    },
    RemoteKey {
        id: "right",
        label: "Right",
        keysym: "Right",
    },
    RemoteKey {
        id: "select",
        label: "OK",
        keysym: "Return",
    },
    RemoteKey {
        id: "back",
        label: "Back",
        keysym: "XF86Back",
    },
    RemoteKey {
        id: "home",
        label: "Home",
        keysym: "XF86HomePage",
    },
    RemoteKey {
        id: "menu",
        label: "Menu",
        keysym: "XF86Menu",
    },
    RemoteKey {
        id: "info",
        label: "Info",
        keysym: "XF86Info",
    },
    RemoteKey {
        id: "source",
        label: "TV source",
        keysym: "XF86TV",
    },
    RemoteKey {
        id: "volume_up",
        label: "Vol +",
        keysym: "XF86AudioRaiseVolume",
    },
    RemoteKey {
        id: "volume_down",
        label: "Vol -",
        keysym: "XF86AudioLowerVolume",
    },
    RemoteKey {
        id: "mute",
        label: "Mute",
        keysym: "XF86AudioMute",
    },
    RemoteKey {
        id: "play",
        label: "Play",
        keysym: "XF86AudioPlay",
    },
    RemoteKey {
        id: "pause",
        label: "Pause",
        keysym: "XF86AudioPause",
    },
    RemoteKey {
        id: "stop",
        label: "Stop",
        keysym: "XF86AudioStop",
    },
    RemoteKey {
        id: "next",
        label: "Next",
        keysym: "XF86AudioNext",
    },
    RemoteKey {
        id: "previous",
        label: "Previous",
        keysym: "XF86AudioPrev",
    },
    RemoteKey {
        id: "fast_forward",
        label: "Forward",
        keysym: "XF86AudioForward",
    },
    RemoteKey {
        id: "rewind",
        label: "Rewind",
        keysym: "XF86AudioRewind",
    },
    RemoteKey {
        id: "power_off",
        label: "Power off",
        keysym: "XF86PowerOff",
    },
];

pub fn key_by_id(id: &str) -> Option<&'static RemoteKey> {
    KEYS.iter().find(|key| key.id == id)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyResult {
    pub id: String,
    pub accepted: bool,
    pub raw_output: String,
    pub root_authenticated: bool,
    pub cleanup_ok: bool,
}

pub fn parse_key_response(output: &str) -> bool {
    let replies: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("boolean "))
        .collect();
    replies == ["true", "true"]
        && output.lines().any(|line| line.trim() == "KEY_DOWN_RC=0")
        && output.lines().any(|line| line.trim() == "KEY_UP_RC=0")
}

pub fn perform_root_key(
    req: &RootRequest,
    runtime: &str,
    id: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(KeyResult, RootProof), String> {
    let key = key_by_id(id).ok_or_else(|| format!("unsupported remote key: {id}"))?;
    let script = format!(
        r#"#!/bin/sh
echo '=== YKTVROOT_REMOTE_BEGIN ==='
/usr/bin/dbus-send --system --print-reply --dest=org.enlightenment.wm /org/enlightenment/wm org.enlightenment.wm.Test.EventKey uint32:1 string:"{keysym}" 2>&1
echo "KEY_DOWN_RC=$?"
/usr/bin/dbus-send --system --print-reply --dest=org.enlightenment.wm /org/enlightenment/wm org.enlightenment.wm.Test.EventKey uint32:0 string:"{keysym}" 2>&1
echo "KEY_UP_RC=$?"
echo '=== YKTVROOT_REMOTE_END ==='
"#,
        keysym = key.keysym,
    );
    let proof = archive_root_exec(req, runtime, &script, log)?;
    if !proof.authenticated_root {
        return Err("root was not authenticated for remote key".to_string());
    }
    if !proof.command_output.contains("=== YKTVROOT_REMOTE_END ===") {
        return Err("remote key script did not complete".to_string());
    }
    let result = KeyResult {
        id: id.to_string(),
        accepted: parse_key_response(&proof.command_output),
        raw_output: proof.command_output.clone(),
        root_authenticated: true,
        cleanup_ok: proof.cleanup.all_absent(),
    };
    Ok((result, proof))
}

pub fn wake_packet(mac: &str) -> Result<[u8; 102], String> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|part| part.len() != 2) {
        return Err("TV has no valid Wi-Fi MAC address".to_string());
    }
    let mut address = [0u8; 6];
    for (byte, part) in address.iter_mut().zip(parts) {
        *byte = u8::from_str_radix(part, 16)
            .map_err(|_| "TV has no valid Wi-Fi MAC address".to_string())?;
    }
    let mut packet = [0xff; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&address);
    }
    Ok(packet)
}

pub fn send_wake(mac: &str) -> Result<(), String> {
    let packet = wake_packet(mac)?;
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_broadcast(true)
        .map_err(|error| error.to_string())?;
    socket
        .send_to(&packet, SocketAddrV4::new(std::net::Ipv4Addr::BROADCAST, 9))
        .map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_remote_accepts_only_verified_key_names() {
        assert_eq!(key_by_id("home").unwrap().keysym, "XF86HomePage");
        assert_eq!(key_by_id("select").unwrap().keysym, "Return");
        assert!(key_by_id("KEY_FACTORY").is_none());
        assert!(key_by_id("home; reboot").is_none());
    }

    #[test]
    fn key_injection_requires_both_key_edges_to_succeed() {
        let good = "method return\n boolean true\nKEY_DOWN_RC=0\nmethod return\n boolean true\nKEY_UP_RC=0\n";
        let bad = "method return\n boolean true\nKEY_DOWN_RC=0\nmethod return\n boolean false\nKEY_UP_RC=0\n";
        assert!(parse_key_response(good));
        assert!(!parse_key_response(bad));
    }

    #[test]
    fn wake_packet_repeats_only_the_selected_mac() {
        let packet = wake_packet("04:CB:01:42:C4:7F").unwrap();
        assert_eq!(&packet[..6], &[0xff; 6]);
        assert_eq!(&packet[6..12], &[4, 203, 1, 66, 196, 127]);
        assert_eq!(&packet[96..102], &[4, 203, 1, 66, 196, 127]);
        assert!(wake_packet("not a mac").is_err());
    }
}
