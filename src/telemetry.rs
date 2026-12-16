use crate::model::{
    AppRow, PackageInfo, TelemetryApplyResult, TelemetryPlan, TelemetryScan, UnitState,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    AppPatterns,
    Markers,
    ServiceMasks,
    AutorunFlags,
}

#[derive(Clone, Debug)]
pub struct TelemetryGroupDef {
    pub id: &'static str,
    pub name: &'static str,
    pub tagline: &'static str,
    pub description: &'static str,
    pub kind: GroupKind,

    pub patterns: &'static [&'static str],
    pub caution: Option<&'static str>,
    pub default_on: bool,
}

pub const FLAGS: &[&str] = &[
    "/opt/usr/apps/tvplus_autorun_enable",
    "/opt/usr/apps/bstr_tvplus_mode",
];

pub const PROTECTED: &[&str] = &[
    "org.tizen.",
    "com.samsung.tv.coba.",
    "com.samsung.tv.home.",
    "display-manager",
    "launcher",
    "drm",
    "youtube",
    "privacy",
    "store",
    "browser",
];

pub const ALL_GROUPS: &[TelemetryGroupDef] = &[
    TelemetryGroupDef {
        id: "ads",
        name: "Ads & ACR",
        tagline: "Targeted advertising and automatic content recognition",
        description:
            "Disables Samsung ad players, the ad web framework, targeted-ad and ACR bridge apps. This is the core tracking/ads group and is safe to run by default.",
        kind: GroupKind::AppPatterns,
        patterns: &[
            "adplayer",
            "ad-web-framework",
            "targeted-ad-service",
            "adplatform",
            "acr-service-app",
            "iacr",
            "acr",
        ],
        caution: None,
        default_on: true,
    },
    TelemetryGroupDef {
        id: "analytics",
        name: "Analytics & Content Recognition",
        tagline: "Viewing analysis, KPI and context collection",
        description:
            "Disables canalysis, PISA, context-aware services, viewing/recognition DB managers, vacuum/photo/subtitle DB managers and analytics agents. Part of the safe default set.",
        kind: GroupKind::AppPatterns,
        patterns: &[
            "canalysis-service",
            "analysis-dbmgr",
            "recognition-dbmgr",
            "samsung-analytics",
            "pisa-service",
            "context-aware-",
            "vd-sc-client-service",
            "ai-discovery-sceneanalyzer",
            "ai-discovery-",
            "photo-datamgr",
            "subtitle-datamgr",
            "xrfw-datamgr",
        ],
        caution: None,
        default_on: true,
    },
    TelemetryGroupDef {
        id: "promo",
        name: "Recommendations & Promo",
        tagline: "TV Plus deep links, reminders and ambient promotions",
        description:
            "Disables TV Plus deep-link promotion, reminder surfaces and ambient feature promotion packages. Opt-in: remove only if you do not use TV Plus / promotions.",
        kind: GroupKind::AppPatterns,
        patterns: &["tvPlusDeeplinker", "reminder", "ambientfte"],
        caution: Some("Opt-in. TV Plus deep links and reminder surfaces stop working."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "voice",
        name: "Voice assistants",
        tagline: "Bixby, Alexa, on-device voice and wake-word services",
        description:
            "Disables Bixby, Alexa, voice wake-up engines, on-device voice, far-field voice, voice ID, utterance recommenders, AI Companion and multi-LLM framework. Opt-in: leave off if you use voice control.",
        kind: GroupKind::AppPatterns,
        patterns: &[
            "bixby",
            "mybixby",
            "alexa-",
            "wakeup-engine-",
            "ondevice-voice",
            "farfieldvoice",
            "voiceid-service",
            "voice-instant-app",
            "voiceassistant-music",
            "utterance-recommender-",
            "multi-llm-framework",
            "AICompanion",
            "wakeupless",
        ],
        caution: Some("Opt-in. Remote microphone / Bixby / Alexa voice features will stop working."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "smartthings",
        name: "SmartThings & IoT",
        tagline: "SmartThings clients, IoT widgets, sensors and cameras",
        description:
            "Disables SmartThings packages and IoT widgets/sensors. Opt-in and recommended OFF by default: the prior full sweep found SmartThingsApp was reinstalled at boot and was believed to be needed by the TV browser workflow. This app only disables packages, never uninstalls them.",
        kind: GroupKind::AppPatterns,
        patterns: &[
            "smartthings",
            "SmartThingsApp",
            "smartthingsfind-",
            "iot-hub-control",
            "iotwidget",
            "iot-service-notification-v2",
            "tvsensor",
            "tvcamera-iot-",
        ],
        caution: Some("KEEP OFF unless you do not use SmartThings or TV-browser workflows. Disabling SmartThingsApp previously caused a boot-time reinstall and blocked the package manager for ~10 minutes."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "health",
        name: "Health & Wellness",
        tagline: "Samsung Health services and trackers",
        description: "Disables Samsung Health TV apps, services and workout trackers. Opt-in.",
        kind: GroupKind::AppPatterns,
        patterns: &["health-mde-", "samsung-health", "samsunghealth"],
        caution: Some("Opt-in. Samsung Health on the TV stops working."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "gaming",
        name: "Gaming & Ambient extras",
        tagline: "Gaming Hub, Game Home, gamepad guide and ambient extras",
        description:
            "Disables Gaming Hub / Game Home / gamepad guide, ambient sound and generative wallpaper packages. Opt-in.",
        kind: GroupKind::AppPatterns,
        patterns: &[
            "ambient-sound",
            "GenerativeWallpaper",
            "gamehome",
            "gaminghub",
            "ghdaemon",
            "ghservice",
            "gamepadguide",
        ],
        caution: Some("Opt-in. Gaming Hub and Game Bar features will no longer be available."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "misc",
        name: "Other telemetry",
        tagline: "Emergency log transmitter and remaining pattern matches",
        description:
            "Disables the emergency-log-transmitter package, which was part of the earlier full telemetry sweep on this TV. Opt-in.",
        kind: GroupKind::AppPatterns,
        patterns: &["emergency-log-transmitter"],
        caution: Some("Opt-in. Includes the emergency log transmitter; review if you rely on emergency alert diagnostics."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "markers",
        name: "Telemetry sentinels (core)",
        tagline: "Persistent sentinels for analytics / ACR / context services",
        description:
            "Creates the vendor kill-switch sentinel files for canalysis, PISA and context-aware services under /opt/usr/share/systemd/system. Persists across reboots and is reversible via the undo log.",
        kind: GroupKind::Markers,
        patterns: &[
            "canalysis-daemon",
            "pisa-service",
            "com.samsung.tv.context-aware-agent",
            "com.samsung.tv.context-aware-service",
        ],
        caution: None,
        default_on: true,
    },
    TelemetryGroupDef {
        id: "assistant_sentinels",
        name: "Assistant & gaming sentinels",
        tagline: "Persistent sentinels for voice, AI Companion and Gaming Hub",
        description:
            "Creates the remaining sentinel files for Bixby/AI Companion/voice services and ghdaemon. Opt-in with the voice/gaming groups.",
        kind: GroupKind::Markers,
        patterns: &[
            "com.samsung.tv.AICompanionAgent",
            "com.samsung.tv.bixby-prov",
            "com.samsung.tv.farfieldvoice",
            "com.samsung.tv.ondevice-voice",
            "com.samsung.tv.wakeupless",
            "com.samsung.tv.voiceid-service",
            "com.samsung.tv.ghdaemon",
            "com.samsung.tv.AICompanionAgent.service",
            "com.samsung.tv.bixby-prov.service",
            "com.samsung.tv.ondevice-voice.service",
            "com.samsung.tv.wakeupless.service",
            "com.samsung.tv.voiceid-service.service",
            "com.samsung.tv.ghdaemon.service",
        ],
        caution: Some("Opt-in. These sentinels suppress voice/AI Companion/Gaming Hub daemons."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "masks",
        name: "Telemetry service masks (core)",
        tagline: "Core telemetry units masked in /run and stopped now",
        description:
            "Masks and stops core telemetry units (adagent, contents-recognition, canalysis, pisa, context-aware, data-service, media-analytics, sp-kpi, ambient-ua, reminder). /run masks are session-only; re-apply after a reboot.",
        kind: GroupKind::ServiceMasks,
        patterns: &[
            "adagent-service.service",
            "contents-recognition-service.service",
            "canalysis-service.service",
            "pisa-service.service",
            "pisa-service.socket",
            "com.samsung.tv.context-aware-agent.service",
            "com.samsung.tv.context-aware-service.service",
            "data-service.service",
            "media-analytics-service.service",
            "org.tizen.tv.sp-kpi.service",
            "ambient-ua-agent.service",
            "reminder-service.service",
        ],
        caution: None,
        default_on: true,
    },
    TelemetryGroupDef {
        id: "assistant_masks",
        name: "Assistant & IoT unit masks",
        tagline: "Voice, SmartThings/IoT unit masks and stops",
        description:
            "Masks and stops voice-assistant, IoT hub and IoT setup units. Opt-in with the voice / SmartThings groups. /run masks are session-only.",
        kind: GroupKind::ServiceMasks,
        patterns: &[
            "com.samsung.tv.bixby-prov.service",
            "com.samsung.tv.voiceassistant-music.service",
            "com.samsung.tv.iot-hub-control.service",
            "com.samsung.tv.iot-hub-control.path",
            "com.samsung.tv.iot-hub-control.vconf.service",
            "iot-hub-control-setup.service",
            "iot-hub-control-setup-factory.service",
            "com.samsung.tv.ondevice-voice.service",
            "com.samsung.tv.wakeupless.service",
            "org.tizen.voice-app.service",
            "org.tizen.voice-client.service",
        ],
        caution: Some("Opt-in. Leave off if you use SmartThings, IoT widgets or voice features."),
        default_on: false,
    },
    TelemetryGroupDef {
        id: "flags",
        name: "TV Plus autorun flags",
        tagline: "Remove /opt/usr/apps TV Plus auto-start flags",
        description:
            "Removes the TV Plus autorun flags so the TV does not auto-start TV Plus from /opt/apps. Opt-in; the flags are restored as empty files by the undo log if they existed.",
        kind: GroupKind::AutorunFlags,
        patterns: FLAGS,
        caution: Some("Opt-in. TV Plus autorun stops; the TV Plus app itself is not uninstalled."),
        default_on: false,
    },
];

pub fn all_markers() -> Vec<&'static str> {
    ALL_GROUPS
        .iter()
        .filter(|g| g.kind == GroupKind::Markers)
        .flat_map(|g| g.patterns.iter().copied())
        .collect()
}

pub fn all_masks() -> Vec<&'static str> {
    ALL_GROUPS
        .iter()
        .filter(|g| g.kind == GroupKind::ServiceMasks)
        .flat_map(|g| g.patterns.iter().copied())
        .collect()
}

pub fn all_groups() -> &'static [TelemetryGroupDef] {
    ALL_GROUPS
}

pub fn group(id: &str) -> Option<&'static TelemetryGroupDef> {
    ALL_GROUPS.iter().find(|g| g.id == id)
}

pub fn all_group_ids() -> Vec<String> {
    ALL_GROUPS.iter().map(|g| g.id.to_string()).collect()
}

pub fn default_group_ids() -> Vec<String> {
    ALL_GROUPS
        .iter()
        .filter(|g| g.default_on)
        .map(|g| g.id.to_string())
        .collect()
}

pub fn normalize_group_ids(ids: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for id in ids {
        if group(id).is_some() && seen.insert(id.clone()) {
            out.push(id.clone());
        }
    }
    out
}

pub fn is_protected(pkg: &str) -> bool {
    let lower = pkg.to_ascii_lowercase();
    PROTECTED
        .iter()
        .any(|p| lower.contains(&p.to_ascii_lowercase()))
}

pub fn matches_patterns(pkg: &str, patterns: &[&str]) -> bool {
    let lower = pkg.to_ascii_lowercase();
    patterns
        .iter()
        .any(|p| lower.contains(&p.to_ascii_lowercase()))
}

pub fn plan_for_scan(scan: &TelemetryScan, selected_groups: &[String]) -> TelemetryPlan {
    let mut plan = TelemetryPlan {
        target: scan.target.clone(),
        group_ids: normalize_group_ids(selected_groups),
        ..Default::default()
    };

    let mut patterns: Vec<&'static str> = Vec::new();
    for id in &plan.group_ids {
        if let Some(def) = group(id) {
            match def.kind {
                GroupKind::AppPatterns => patterns.extend_from_slice(def.patterns),
                GroupKind::Markers => plan
                    .markers
                    .extend(def.patterns.iter().map(|s| s.to_string())),
                GroupKind::ServiceMasks => plan
                    .masks
                    .extend(def.patterns.iter().map(|s| s.to_string())),
                GroupKind::AutorunFlags => plan
                    .flags
                    .extend(def.patterns.iter().map(|s| s.to_string())),
            }
        }
    }
    dedup(&mut plan.markers);
    dedup(&mut plan.masks);
    dedup(&mut plan.flags);

    let mut apps_by_pkg: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &scan.apps {
        apps_by_pkg
            .entry(row.package.clone())
            .or_default()
            .push(row.app_id.clone());
    }

    let mut pkg_set = BTreeSet::new();
    let mut app_set = BTreeSet::new();
    for pkg in &scan.packages {
        if is_protected(&pkg.id) || !matches_patterns(&pkg.id, &patterns) {
            continue;
        }
        pkg_set.insert(pkg.id.clone());
        match apps_by_pkg.get(&pkg.id) {
            Some(ids) if !ids.is_empty() => {
                for id in ids {
                    app_set.insert(id.clone());
                }
            }
            _ => {
                app_set.insert(pkg.id.clone());
            }
        }
    }
    plan.packages = pkg_set.into_iter().collect();
    plan.apps = app_set.into_iter().collect();
    plan
}

pub fn group_match_count(
    scan: &TelemetryScan,
    selected_groups: &[String],
    group_id: &str,
) -> usize {
    let mut ids = selected_groups.to_vec();
    if !ids.iter().any(|id| id == group_id) {
        ids.push(group_id.to_string());
    }
    let _ = &ids;
    match group(group_id).map(|g| g.kind) {
        Some(GroupKind::AppPatterns) => {
            let def = group(group_id).unwrap();
            let mut apps_by_pkg: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for row in &scan.apps {
                apps_by_pkg
                    .entry(row.package.clone())
                    .or_default()
                    .push(row.app_id.clone());
            }
            let mut count = 0usize;
            for pkg in &scan.packages {
                if is_protected(&pkg.id) || !matches_patterns(&pkg.id, def.patterns) {
                    continue;
                }
                count += apps_by_pkg
                    .get(&pkg.id)
                    .map(|v| v.len())
                    .unwrap_or(1)
                    .max(1);
            }
            count
        }
        Some(GroupKind::Markers) => {
            if selected_groups.iter().any(|s| s == group_id) {
                scan.markers.values().filter(|v| **v).count()
            } else {
                scan.markers.len()
            }
        }
        Some(GroupKind::ServiceMasks) => scan.units.len(),
        Some(GroupKind::AutorunFlags) => {
            if selected_groups.iter().any(|s| s == group_id) {
                scan.flags.values().filter(|v| **v).count()
            } else {
                scan.flags.len()
            }
        }
        None => 0,
    }
}

fn dedup(list: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    list.retain(|v| seen.insert(v.clone()));
}

fn sh_word_list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| {
            debug_assert!(s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/')));
            s.clone()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn all_known_markers() -> String {
    sh_word_list(
        &all_markers()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )
}

fn all_known_masks() -> String {
    sh_word_list(
        &all_masks()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
    )
}

fn all_known_flags() -> String {
    sh_word_list(&FLAGS.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

const SMACK_PREFIX: &str = r#"if [ "$(cat /proc/self/attr/current 2>/dev/null)" != "System" ]; then
  echo -n "System" > /proc/self/attr/current 2>/dev/null || true
fi
"#;

pub fn scan_script() -> String {
    format!(
        r#"#!/bin/sh
# YKTVRoot telemetry state scanner (read-only)
set -u
{smack}
PKGCMD=""
for candidate in /usr/bin/pkgcmd /usr/sbin/pkgcmd /bin/pkgcmd; do
  if [ -x "$candidate" ]; then PKGCMD="$candidate"; break; fi
done
SQLITE=/usr/bin/sqlite3
DB=/opt/dbspace/.pkgmgr_parser.db
echo "=== YKTVROOT_SCAN_BEGIN ==="
echo "=== PACKAGES_BEGIN ==="
if [ -n "$PKGCMD" ]; then "$PKGCMD" -l 2>&1; else echo "ERROR pkgcmd-not-found"; fi
echo "=== PACKAGES_END ==="
echo "=== APPS_BEGIN ==="
if [ -x "$SQLITE" ] && [ -e "$DB" ]; then
  "$SQLITE" "$DB" "select package || '|' || app_id || '|' || ifnull(app_disable,'') from package_app_info order by package, app_id;" 2>&1
fi
echo "=== APPS_END ==="
echo "=== MARKERS_BEGIN ==="
for m in {markers}; do
  if [ -e "/opt/usr/share/systemd/system/$m" ]; then echo "present $m"; else echo "absent $m"; fi
done
echo "=== MARKERS_END ==="
echo "=== UNITS_BEGIN ==="
for u in {masks}; do
  masked=0
  [ -e "/run/systemd/system/$u" ] && masked=1
  st=$(systemctl is-active "$u" 2>/dev/null || true)
  [ -z "$st" ] && st=unknown
  echo "$u|$masked|$st"
done
echo "=== UNITS_END ==="
echo "=== FLAGS_BEGIN ==="
for f in {flags}; do
  if [ -e "$f" ]; then echo "present $f"; else echo "absent $f"; fi
done
echo "=== FLAGS_END ==="
echo "=== YKTVROOT_SCAN_END ==="
"#,
        smack = SMACK_PREFIX,
        markers = all_known_markers(),
        masks = all_known_masks(),
        flags = all_known_flags(),
    )
}

pub fn parse_scan(target: &str, scanned_at: String, output: &str) -> TelemetryScan {
    let mut scan = TelemetryScan {
        target: target.to_string(),
        scanned_at,
        ..Default::default()
    };
    let mut section = "";
    for line in output.lines() {
        match line.trim() {
            "=== PACKAGES_BEGIN ===" => {
                section = "packages";
                continue;
            }
            "=== PACKAGES_END ===" => {
                section = "";
                continue;
            }
            "=== APPS_BEGIN ===" => {
                section = "apps";
                continue;
            }
            "=== APPS_END ===" => {
                section = "";
                continue;
            }
            "=== MARKERS_BEGIN ===" => {
                section = "markers";
                continue;
            }
            "=== MARKERS_END ===" => {
                section = "";
                continue;
            }
            "=== UNITS_BEGIN ===" => {
                section = "units";
                continue;
            }
            "=== UNITS_END ===" => {
                section = "";
                continue;
            }
            "=== FLAGS_BEGIN ===" => {
                section = "flags";
                continue;
            }
            "=== FLAGS_END ===" => {
                section = "";
                continue;
            }
            _ => {}
        }
        let trimmed = line.trim();
        match section {
            "packages" => {
                if let Some(pkgid) = bracket_field(trimmed, "pkgid [") {
                    let kind = bracket_field(trimmed, "pkg_type [").unwrap_or_default();
                    let name = bracket_field(trimmed, "name [").unwrap_or_default();
                    scan.packages.push(PackageInfo {
                        id: pkgid,
                        name,
                        kind,
                        raw: trimmed.to_string(),
                    });
                }
            }
            "apps" => {
                let parts: Vec<&str> = trimmed.split('|').collect();
                if parts.len() >= 3 && !parts[0].is_empty() && !parts[1].is_empty() {
                    let disabled = parts[2].eq_ignore_ascii_case("true");
                    scan.apps.push(AppRow {
                        package: parts[0].to_string(),
                        app_id: parts[1].to_string(),
                        disabled,
                    });
                }
            }
            "markers" => {
                if let Some(rest) = trimmed.strip_prefix("present ") {
                    scan.markers.insert(rest.trim().to_string(), true);
                } else if let Some(rest) = trimmed.strip_prefix("absent ") {
                    scan.markers.insert(rest.trim().to_string(), false);
                }
            }
            "units" => {
                let parts: Vec<&str> = trimmed.split('|').collect();
                if parts.len() >= 3 {
                    scan.units.push(UnitState {
                        name: parts[0].to_string(),
                        masked: parts[1] == "1",
                        state: parts[2].to_string(),
                    });
                }
            }
            "flags" => {
                if let Some(rest) = trimmed.strip_prefix("present ") {
                    scan.flags.insert(rest.trim().to_string(), true);
                } else if let Some(rest) = trimmed.strip_prefix("absent ") {
                    scan.flags.insert(rest.trim().to_string(), false);
                }
            }
            _ => {}
        }
    }
    scan.total_apps = scan.apps.len();
    scan.disabled_count = scan.apps.iter().filter(|a| a.disabled).count();
    scan
}

fn bracket_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    Some(rest[..end].to_string())
}

pub fn build_apply_script(plan: &TelemetryPlan, dry_run: bool) -> String {
    let apps: String = plan
        .apps
        .iter()
        .map(|s| format!("{s}\n"))
        .collect::<Vec<_>>()
        .join("");
    let markers = sh_word_list(&plan.markers);
    let masks = sh_word_list(&plan.masks);
    let flags = sh_word_list(&plan.flags);
    let dry = if dry_run { "1" } else { "0" };
    format!(
        r#"#!/bin/sh
# YKTVRoot telemetry apply script. Disable-only; never uninstalls packages.
set -u
{smack}
DRY_RUN={dry}
PKGCMD=""
for candidate in /usr/bin/pkgcmd /usr/sbin/pkgcmd /bin/pkgcmd; do
  if [ -x "$candidate" ]; then PKGCMD="$candidate"; break; fi
done
SQLITE=/usr/bin/sqlite3
DB=/opt/dbspace/.pkgmgr_parser.db
TS=$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)
UNDO="/opt/usr/data/yktvroot-undo-$TS-$$.sh"
REPORT="/opt/usr/data/yktvroot-report-$TS-$$.txt"
APPS_FILE="/tmp/yktvroot-apps-$TS-$$.txt"
mkdir -p /opt/usr/share /opt/usr/data 2>/dev/null || true
log() {{ echo "$@" >> "$REPORT" 2>/dev/null || true; }}
out() {{ echo "$@"; echo "$@" >> "$REPORT" 2>/dev/null || true; }}

if [ ! -x "$PKGCMD" ]; then
  out "FATAL pkgcmd not executable"
  exit 1
fi

APP_LIST=$("$PKGCMD" -l 2>/dev/null)
if [ -z "$APP_LIST" ]; then
  out "FATAL pkgcmd -l returned no packages (label=$(cat /proc/self/attr/current 2>/dev/null))"
  exit 1
fi
PKG_COUNT=$(printf '%s\n' "$APP_LIST" | sed '/^[[:space:]]*$/d' | wc -l | tr -d ' ')

APPS=$(cat <<'YKTVROOT_APPS_EOF'
{apps}YKTVROOT_APPS_EOF
)
printf '%s\n' "$APPS" > "$APPS_FILE"
APP_COUNT=$(printf '%s\n' "$APPS" | sed '/^[[:space:]]*$/d' | wc -l | tr -d ' ')
MARKER_LIST="{markers}"
MASK_LIST="{masks}"
FLAG_LIST="{flags}"

if [ "$DRY_RUN" = "1" ]; then
  out "DRY_RUN=1"
  out "inventory_packages=$PKG_COUNT"
  out "packages_matched={pkg_count}"
  out "apps_matched=$APP_COUNT"
  would=0; already=0
  while IFS= read -r a; do
    [ -z "$a" ] && continue
    case "$a" in *[!A-Za-z0-9@._-]*) out "REFUSE_BAD_APP $a"; continue ;; esac
    cur=$("$SQLITE" "$DB" "select app_disable from package_app_info where app_id='$a';" 2>/dev/null || true)
    if [ "$cur" = "true" ]; then already=$((already+1)); out "already_disabled $a"; else would=$((would+1)); out "would_disable $a"; fi
  done < "$APPS_FILE"
  out "would_disable=$would already_disabled=$already"
  for m in $MARKER_LIST; do
    if [ -e "/opt/usr/share/systemd/system/$m" ]; then out "marker_present $m"; else out "would_marker $m"; fi
  done
  for u in $MASK_LIST; do
    exists=0
    for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /prd/usr/lib/systemd/system; do [ -e "$d/$u" ] && exists=1 && break; done
    [ "$exists" -eq 0 ] && {{ out "mask_missing $u"; continue; }}
    if [ -e "/run/systemd/system/$u" ]; then out "mask_present $u"; else out "would_mask $u"; fi
  done
  for f in $FLAG_LIST; do
    if [ -e "$f" ]; then out "would_remove_flag $f"; else out "flag_absent $f"; fi
  done
  rm -f "$APPS_FILE" 2>/dev/null || true
  echo "YKTVROOT_TELEMETRY_DONE"
  exit 0
fi

mkdir -p /opt/usr/data 2>/dev/null || true
if ! printf '%s\n' '#!/bin/sh' '# YKTVRoot undo log. Replay with: cat <this file> | sh' 'echo YKTVRoot undo starting...' > "$UNDO" 2>/dev/null; then
  out "FATAL cannot create undo log $UNDO"
  exit 1
fi
log "--- yktvroot telemetry apply $TS label=$(cat /proc/self/attr/current 2>/dev/null) ---"
log "inventory packages=$PKG_COUNT apps=$APP_COUNT"

DISABLED=0; ALREADY=0; FAILED=0
while IFS= read -r a; do
  [ -z "$a" ] && continue
  case "$a" in *[!A-Za-z0-9@._-]*) out "REFUSE_BAD_APP $a"; FAILED=$((FAILED+1)); continue ;; esac
  cur=$("$SQLITE" "$DB" "select app_disable from package_app_info where app_id='$a';" 2>/dev/null || true)
  if [ "$cur" = "true" ]; then ALREADY=$((ALREADY+1)); log "already_disabled $a"; continue; fi
  printf '%s\n' "pkgcmd -A -t app -n '$a' --global" >> "$UNDO"
  "$PKGCMD" -D -t app -n "$a" --global >/tmp/yktvroot-pkgcmd.out 2>&1 || true
  now=$("$SQLITE" "$DB" "select app_disable from package_app_info where app_id='$a';" 2>/dev/null || true)
  if [ "$now" = "true" ]; then
    DISABLED=$((DISABLED+1)); log "disabled $a"
  else
    FAILED=$((FAILED+1)); out "FAILED_DISABLE $a out=$(tail -2 /tmp/yktvroot-pkgcmd.out 2>/dev/null | tr '\n' ' ')"
  fi
done < "$APPS_FILE"

MARKERS_CREATED=0; MARKERS_EXISTING=0
mkdir -p /opt/usr/share/systemd/system 2>/dev/null || true
for m in $MARKER_LIST; do
  if [ -e "/opt/usr/share/systemd/system/$m" ]; then
    MARKERS_EXISTING=$((MARKERS_EXISTING+1))
  else
    if : > "/opt/usr/share/systemd/system/$m" 2>/dev/null; then
      MARKERS_CREATED=$((MARKERS_CREATED+1)); log "marker $m"
      printf '%s\n' "rm -f /opt/usr/share/systemd/system/$m" >> "$UNDO"
    else
      out "FAILED_MARKER $m"
    fi
  fi
done

FLAGS_REMOVED=0
for f in $FLAG_LIST; do
  if [ -e "$f" ]; then
    printf '%s\n' "test -e $f || : > $f" >> "$UNDO"
    if rm -f "$f" 2>/dev/null; then FLAGS_REMOVED=$((FLAGS_REMOVED+1)); log "removed $f"; else out "FAILED_FLAG_REMOVE $f"; fi
  fi
done

MASKED=0; MASK_MISSING=0; STOPPED=0; STOP_FAIL=0
mkdir -p /run/systemd/system 2>/dev/null || true
for u in $MASK_LIST; do
  exists=0
  for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /prd/usr/lib/systemd/system; do [ -e "$d/$u" ] && exists=1 && break; done
  if [ "$exists" -eq 0 ]; then MASK_MISSING=$((MASK_MISSING+1)); log "mask_missing $u"; continue; fi
  if [ ! -e "/run/systemd/system/$u" ]; then
    if ln -sf /dev/null "/run/systemd/system/$u" 2>/dev/null; then
      MASKED=$((MASKED+1)); log "masked $u"
      printf '%s\n' "rm -f /run/systemd/system/$u" >> "$UNDO"
    fi
  fi
done
systemctl daemon-reload 2>/dev/null || true
for u in $MASK_LIST; do
  exists=0
  for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /prd/usr/lib/systemd/system; do [ -e "$d/$u" ] && exists=1 && break; done
  [ "$exists" -eq 0 ] && continue
  systemctl stop "$u" 2>/dev/null || true
  st=$(systemctl is-active "$u" 2>/dev/null || true)
  case "$st" in
    inactive|failed) STOPPED=$((STOPPED+1)); log "stopped $u ($st)" ;;
    *) STOP_FAIL=$((STOP_FAIL+1)); out "STOP_FAIL $u state=${{st:-unknown}}" ;;
  esac
done
printf '%s\n' 'systemctl daemon-reload 2>/dev/null || true' >> "$UNDO"

DIS=$("$SQLITE" "$DB" "select count(*) from package_app_info where app_disable='true';" 2>/dev/null || true)
out "packages_matched={pkg_count}"
out "apps_matched=$APP_COUNT"
out "disabled=$DISABLED already=$ALREADY failed=$FAILED"
out "markers_created=$MARKERS_CREATED markers_existing=$MARKERS_EXISTING"
out "masks_new=$MASKED mask_missing=$MASK_MISSING stopped=$STOPPED stop_fail=$STOP_FAIL"
out "flags_removed=$FLAGS_REMOVED"
out "db_disabled_rows=$DIS"
out "undo_log=$UNDO"
out "report=$REPORT"
echo "=== YKTVROOT_UNDO_BEGIN ==="
cat "$UNDO" 2>/dev/null || true
echo "=== YKTVROOT_UNDO_END ==="
rm -f "$APPS_FILE" /tmp/yktvroot-pkgcmd.out 2>/dev/null || true
echo "YKTVROOT_TELEMETRY_DONE"
"#,
        smack = SMACK_PREFIX,
        dry = dry,
        apps = apps,
        markers = markers,
        masks = masks,
        flags = flags,
        pkg_count = plan.packages.len(),
    )
}

pub fn undo_replay_command(undo: &str, undo_label: &str) -> String {
    let safe = undo.replace("YKTVROOT_UNDO_EOF", "YKTVROOT_UNDO_EOF_SAFE");
    format!(
        r#"echo "Replaying YKTVRoot undo: {label}"
cat <<'YKTVROOT_UNDO_EOF' | /bin/sh
{safe}
YKTVROOT_UNDO_EOF
if [ -x /usr/bin/sqlite3 ] && [ -e /opt/dbspace/.pkgmgr_parser.db ]; then
  echo "db_disabled_rows_after=$(/usr/bin/sqlite3 /opt/dbspace/.pkgmgr_parser.db "select count(*) from package_app_info where app_disable='true';" 2>/dev/null)"
fi
echo "YKTVROOT_UNDO_DONE"
"#,
        label = undo_label.replace('"', ""),
        safe = safe,
    )
}

pub fn extract_undo(output: &str) -> Option<String> {
    let start = output.find("=== YKTVROOT_UNDO_BEGIN ===")?;
    let rest = &output[start + "=== YKTVROOT_UNDO_BEGIN ===".len()..];
    let end = rest.find("=== YKTVROOT_UNDO_END ===")?;
    let text = rest[..end].trim_start_matches(['\r', '\n']);
    Some(text.trim_end_matches(['\r', '\n']).to_string() + "\n")
}

pub fn parse_apply_result(
    target: &str,
    dry_run: bool,
    output: &str,
    root_authenticated: bool,
    cleanup_ok: bool,
    plan: Option<&TelemetryPlan>,
) -> TelemetryApplyResult {
    let mut result = TelemetryApplyResult {
        target: target.to_string(),
        dry_run,
        raw_output: output.to_string(),
        root_authenticated,
        cleanup_ok,
        ..Default::default()
    };
    if dry_run {
        if let Some(p) = plan {
            result.packages_matched = p.packages.len();
            result.apps_matched = p.apps.len();
        }
    }
    for raw in output.lines() {
        for token in raw.split_whitespace() {
            let Some((key, val)) = token.split_once('=') else {
                continue;
            };
            let n = || val.trim().parse::<usize>().ok();
            match key {
                "packages_matched" => {
                    result.packages_matched = n().unwrap_or(result.packages_matched)
                }
                "apps_matched" => result.apps_matched = n().unwrap_or(result.apps_matched),
                "disabled" => result.apps_disabled = n().unwrap_or(0),
                "already" | "already_disabled" => result.apps_already_disabled = n().unwrap_or(0),
                "failed" => result.apps_failed = n().unwrap_or(0),
                "markers_created" | "would_marker" => {
                    result.markers_created = n().unwrap_or(result.markers_created)
                }
                "markers_existing" | "marker_present" => {
                    result.markers_existing = n().unwrap_or(result.markers_existing)
                }
                "masks_new" | "would_mask" => {
                    result.units_masked = n().unwrap_or(result.units_masked)
                }
                "mask_missing" => {}
                "stopped" => result.units_stopped = n().unwrap_or(0),
                "stop_fail" => result.unit_stop_failures = n().unwrap_or(0),
                "flags_removed" | "would_remove_flag" => {
                    result.flags_removed = n().unwrap_or(result.flags_removed)
                }
                "db_disabled_rows" | "db_disabled_rows_after" => {
                    result.db_disabled_rows_after = n()
                }
                "undo_log" => result.undo_log_tv_path = Some(val.to_string()),
                "report" => result.report_tv_path = Some(val.to_string()),
                _ => {}
            }
        }
    }
    if dry_run {
        result.apps_disabled = output
            .lines()
            .filter(|l| l.trim().starts_with("would_disable "))
            .count();
        result.apps_already_disabled = output
            .lines()
            .filter(|l| l.trim().starts_with("already_disabled "))
            .count();
        result.markers_created = output
            .lines()
            .filter(|l| l.trim().starts_with("would_marker "))
            .count();
        result.markers_existing = output
            .lines()
            .filter(|l| l.trim().starts_with("marker_present "))
            .count();
        result.units_masked = output
            .lines()
            .filter(|l| l.trim().starts_with("would_mask "))
            .count();
        result.flags_removed = output
            .lines()
            .filter(|l| l.trim().starts_with("would_remove_flag "))
            .count();
        result.apps_disabled = output
            .lines()
            .filter(|l| l.trim().starts_with("would_disable="))
            .filter_map(|l| {
                l.split_once('=')
                    .and_then(|(_, v)| v.split_whitespace().next())
            })
            .filter_map(|v| v.parse().ok())
            .next()
            .unwrap_or(result.apps_disabled);
    }
    result.undo_content = extract_undo(output);
    result.summary_lines = output
        .lines()
        .filter(|l| {
            let t = l.trim();
            let key = t.split_once('=').map(|(k, _)| k).unwrap_or("");
            matches!(
                key,
                "DRY_RUN"
                    | "packages_matched"
                    | "apps_matched"
                    | "disabled"
                    | "markers_created"
                    | "masks_new"
                    | "flags_removed"
                    | "db_disabled_rows"
                    | "would_disable"
                    | "already_disabled"
                    | "undo_log"
                    | "report"
            ) || t.starts_with("FATAL")
                || t.starts_with("STOP_FAIL")
                || t.starts_with("FAILED_")
        })
        .map(|s| s.trim().to_string())
        .collect();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_and_patterns_match_prior_script() {
        assert!(is_protected("org.tizen.reminder"));
        assert!(is_protected("com.samsung.tv.AICompanionUILauncher"));
        assert!(is_protected("com.samsung.tv.home.game"));
        assert!(is_protected("unified-drm-fps"));
        assert!(!is_protected("com.samsung.tv.adplayer"));
        assert!(!is_protected("adplatform"));
        assert!(matches_patterns(
            "com.samsung.tv.targeted-ad-service",
            &["targeted-ad-service"]
        ));
        assert!(matches_patterns("adplatform", &["adplayer", "adplatform"]));
        assert!(!matches_patterns(
            "com.samsung.tv.coba.adagent",
            &["adplayer", "adplatform"]
        ));
    }

    #[test]
    fn scan_parser_reads_sections() {
        let raw = r#"junk
=== PACKAGES_BEGIN ===
  system apps	pkg_type [tpk]	pkgid [com.example.adplayer]	name [Ad Player]	version [1]	storage [internal]
  system apps	pkg_type [tpk]	pkgid [org.tizen.ssoservice]	name [sso-service]	version [1]	storage [internal]
=== PACKAGES_END ===
=== APPS_BEGIN ===
com.example.adplayer|com.example.adplayer|false
com.example.adplayer|com.example.extra|true
com.example.other|com.example.other|false
=== APPS_END ===
=== MARKERS_BEGIN ===
present canalysis-daemon
absent pisa-service
=== MARKERS_END ===
=== UNITS_BEGIN ===
canalysis-service.service|1|inactive
pisa-service.service|0|failed
=== UNITS_END ===
=== FLAGS_BEGIN ===
absent /opt/usr/apps/tvplus_autorun_enable
=== FLAGS_END ===
"#;
        let scan = parse_scan("192.0.2.5", "now".into(), raw);
        assert_eq!(scan.packages.len(), 2);
        assert_eq!(scan.apps.len(), 3);
        assert_eq!(scan.disabled_count, 1);
        assert_eq!(scan.total_apps, 3);
        assert_eq!(scan.markers.get("canalysis-daemon"), Some(&true));
        assert_eq!(scan.units.len(), 2);
        assert!(scan.units[0].masked);
        assert_eq!(
            scan.flags.get("/opt/usr/apps/tvplus_autorun_enable"),
            Some(&false)
        );

        let selected = vec!["ads".to_string(), "markers".to_string()];
        let plan = plan_for_scan(&scan, &selected);
        assert_eq!(plan.packages, vec!["com.example.adplayer"]);
        assert_eq!(plan.apps, vec!["com.example.adplayer", "com.example.extra"]);
        assert_eq!(plan.markers.len(), 4);
        assert!(plan.masks.is_empty());
        assert!(plan.flags.is_empty());
    }

    #[test]
    fn script_contains_only_selected_groups() {
        let plan = TelemetryPlan {
            target: "192.0.2.5".into(),
            group_ids: vec!["ads".into(), "masks".into()],
            packages: vec!["adplatform".into()],
            apps: vec!["adplatform.ADPlayer".into()],
            markers: vec![],
            masks: vec!["canalysis-service.service".into()],
            flags: vec![],
        };
        let script = build_apply_script(&plan, false);
        assert!(script.contains("adplatform.ADPlayer"));
        assert!(script.contains("MASK_LIST=\"canalysis-service.service\""));
        assert!(!script.contains("MASK_LIST=\"pisa-service.service\""));
        assert!(!script.contains("'canalysis-service.service'"));
        assert!(script.contains("YKTVROOT_UNDO_BEGIN"));
        assert!(script.contains("=== YKTVROOT_UNDO_END ==="));
        let dry = build_apply_script(&plan, true);
        assert!(dry.contains("DRY_RUN=1"));
        assert!(!dry.contains("pkgcmd -D -t app -n \"$a\" --global >/tmp/yktvroot-pkgcmd.out"));
    }

    #[test]
    fn parses_apply_result_and_undo() {
        let out = "packages_matched=2\napps_matched=3\ndisabled=2 already=1 failed=0\nmarkers_created=4 markers_existing=2\nmasks_new=1 mask_missing=0 stopped=1 stop_fail=0\nflags_removed=2\ndb_disabled_rows=5\nundo_log=/opt/usr/data/x.sh\nreport=/opt/usr/data/r.txt\n=== YKTVROOT_UNDO_BEGIN ===\npkgcmd -A -t app -n 'x' --global\n=== YKTVROOT_UNDO_END ===\n";
        let r = parse_apply_result("192.0.2.5", false, out, true, true, None);
        assert_eq!(r.packages_matched, 2);
        assert_eq!(r.apps_matched, 3);
        assert_eq!(r.apps_disabled, 2);
        assert_eq!(r.apps_already_disabled, 1);
        assert_eq!(r.markers_created, 4);
        assert_eq!(r.markers_existing, 2);
        assert_eq!(r.units_masked, 1);
        assert_eq!(r.units_stopped, 1);
        assert_eq!(r.flags_removed, 2);
        assert_eq!(r.db_disabled_rows_after, Some(5));
        assert_eq!(r.undo_log_tv_path.as_deref(), Some("/opt/usr/data/x.sh"));
        assert!(r.undo_content.unwrap().contains("pkgcmd -A"));
    }
}
