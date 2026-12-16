# YKTVRoot v0.1.0

**Samsung Tizen TV manager, archive-root toolkit, home-screen installer and reversible telemetry cleanup — native Rust desktop app with a matching CLI.**

[YKTV](https://github.com/YouKnowChatta/YKTV) is an offline launcher for Samsung Tizen 9 TVs. It comes with four themes. Open **Settings → Themes** in YKTV to choose Arcade, Orbital, Palms, or Wildstyle.

YKTVRoot is target-agnostic: no TV IP is hardcoded. On first launch, scan your local network for Samsung Tizen TVs, pick one, and manage it from a single desktop app. Device discovery, device info, app status/launch/close, cached snapshots and the Overview dashboard use **unprivileged Tizen REST/DIAL endpoints**; the root, Home & Apps, Telemetry and Shell tools use the local **archive-root** chain with explicit prompts, cleanup and undo logs.

Use YKTVRoot only on TVs you own or are explicitly authorized to test. Root, widget installs and Home changes modify your TV.

## Features

- **Native desktop UI (Rust + egui/eframe)**
  - Navy/mint card UI with a painted TV display, grouped sidebar, responsive layout down to 860 px wide, compact row mode and concise labels.
  - Background worker threads, cached snapshots and virtualized list rendering; settled pages do not schedule continuous repaints.
- **Unprivileged device manager**
  - **Overview** — cached device facts (model, internal model, OS, power, resolution, network, Wi-Fi MAC, firmware, DUID, address) and online/offline state.
  - **Devices** — auto-detected private `/24` LAN discovery on TCP/8001, manual IP add, saved TVs, active-TV selector.
  - **Apps** — real Tizen REST and DIAL status for 8 verified app presets (YouTube, Netflix, Prime Video, Disney+, Hulu, Apple TV, Spotify, Twitch) with Launch/Close actions.
  - **Activity** — persisted device/app events plus a session task log.
  - **Settings** — auto-refresh interval, timeout, compact rows, scan range, cached-data clearing, tool paths, signer provisioning and root-tool settings.
- **Probe** — read-only checks: device API, open ports, Developer Mode / Host PC IP gate, SDB, OpenSSL, profile match, payload and ordered root-method plan.
- **Root** — archive-root chain (SVE-2025-50109 SDB package-name injection → signed tar via `sdbd-tarlauncher` → volatile `uid=0`). Every run verifies its own uid=0 proof and staging cleanup.
- **Home & Apps** — inspect/sign/install `.wgt` widgets, read and assign native Home + `home_appid` + `startup_appid` with full readback and previous-Home restore, and launch installed apps as root.
- **Telemetry** — scan current packages/app rows/sentinels/unit masks/flags, preview matched app IDs, dry-run, apply selected disable-only groups and restore from undo logs.
- **Root Shell** — run one-off uid=0 commands through the same chain.
- **Profiles & methods** — per-model and per-firmware profiles can list multiple ordered root methods; Auto mode tries all matching methods in verified-first priority order. Add TVs or software versions with TOML files. See [docs/PROFILES.md](docs/PROFILES.md).
- **CLI** — every feature is scriptable with JSON output.

## Requirements & tools

| Tool | Required? | Why |
| --- | --- | --- |
| **OpenSSL** | yes (root/Home/Telemetry tools) | Generates an ephemeral RSA-2048 key and signs the temporary tar.gz verified by Samsung's archive launcher. |
| **Samsung SDB** | yes (root/Home/Telemetry tools) | Samsung's debug bridge used for the SVE-2025-50109 package-name injection and staging uploads. Proprietary Samsung/Tizen software; **not bundled**. |
| **Node.js LTS** | optional (widget signing only) | Runs the bundled `tizen.js` signer when signing unsigned `.wgt` widgets. Not needed for probing, root, telemetry, device manager, or installing already-signed widgets. |
| **TV certificate bundle** | optional (widget signing only) | Existing Samsung developer certificates stored on your TV. YKTVRoot can copy them over root into a private 0600 file; secrets are never shown or logged. |
| **Bundled assets** | included | `SamsungTvArchiveRoot.dll`, `HomeRouting` .NET helper, and the `tizen.js` signer library + wrapper. |

Detailed per-OS install steps (Linux, macOS, Windows, build-from-source dependencies, SDB install, TV Developer Mode) are in **[docs/INSTALL.md](docs/INSTALL.md)**. On first launch, **Settings → System & tools** also checks your system and shows OS-specific copyable install commands with these explanations.

## Install

### Linux release binary

Download `yktvroot-v0.1.0-linux-x86_64.tar.gz` from the GitHub Releases page:

```sh
tar -xzf yktvroot-v0.1.0-linux-x86_64.tar.gz
install -m 755 yktvroot-v0.1.0-linux-x86_64/yktvroot ~/.local/bin/yktvroot
yktvroot
```

Optional desktop launcher entry: see [docs/INSTALL.md](docs/INSTALL.md#linux-desktop-entry). Install OpenSSL (usually already present) and Samsung SDB, or open **Settings → System & tools** in the app for exact commands.

### Build from source

Requirements: Rust stable (1.95+ tested), a C compiler/linker, OpenGL/Wayland/X11 development libraries, and `pkg-config`. Then:

```sh
cargo build --release
./target/release/yktvroot
cargo test
```

The release binary is `target/release/yktvroot` (Windows: `target\release\yktvroot.exe`). Full build prerequisites per OS are in [docs/INSTALL.md](docs/INSTALL.md#build-from-source).

### On the TV (needed for SDB root tools)

1. Turn the TV on and connect it to the same LAN as this computer.
2. Open **Apps → App Settings**, enter PIN `12345`.
3. Enable **Developer Mode** and set **Host PC IP** to this computer's LAN address.
4. Fully power-cycle the TV (unplug for about a minute if standby does not restart it).
5. In YKTVRoot choose the TV on **Devices**, then use **Probe** and **Root**.

## First run (GUI)

1. **Overview** — press **Scan local network** or add an IP on **Devices**. The TV is saved and refreshed in a background thread; cached info appears immediately on later launches.
2. **Apps** — see real status (Ready / Running / On screen / Not found) and Launch/Close presets. **Activity** lists events and logs.
3. **Settings → System & tools** — install missing tools (OpenSSL/SDB; Node + cert bundle only for signing). Press **Re-check** after installing.
4. **Probe → Root** — check readiness, then obtain and verify uid=0.
5. **Telemetry** — Scan, review default groups, Dry-run, then Apply; or **Home & Apps** to install a widget or change Home.

Desktop UI page names can be opened directly with `yktvroot --page overview|devices|apps|probe|root|home|telemetry|shell|activity|profiles|settings`.

## CLI cheat sheet

```sh
yktvroot                              # desktop UI
yktvroot discover                     # scan auto-detected private LAN ranges
yktvroot discover --range 192.168.1.0/24 --json
yktvroot doctor                       # dependency report + OS install guidance
yktvroot --host 192.168.1.50 probe
yktvroot --host 192.168.1.50 exploit
yktvroot --host 192.168.1.50 root exec "id; uname -a"
yktvroot --host 192.168.1.50 root shell

yktvroot --host 192.168.1.50 telemetry scan
yktvroot --host 192.168.1.50 telemetry apply --dry-run
yktvroot --host 192.168.1.50 telemetry apply --groups all --dry-run
yktvroot --host 192.168.1.50 telemetry apply --yes
yktvroot --host 192.168.1.50 telemetry apply --groups ads,analytics --yes
yktvroot --host 192.168.1.50 telemetry undo --list
yktvroot --host 192.168.1.50 telemetry undo --yes

yktvroot home inspect ./MyHome-unsigned.wgt
yktvroot --host 192.168.1.50 home provision-certs
yktvroot home sign ./MyHome-unsigned.wgt
yktvroot --host 192.168.1.50 home install ./MyHome-signed.wgt --yes
yktvroot --host 192.168.1.50 home scan
yktvroot --host 192.168.1.50 home set CoastLnchr.Coast --yes
yktvroot --host 192.168.1.50 home set CoastLnchr.Coast --no-startup --yes
yktvroot --host 192.168.1.50 home launch xvvl3S1TT1.TizenTubeStandalone

yktvroot profiles
```

Global flags: `--host`, `--host-ip`, `--sdb`, `--profile`, `--json`; GUI page flag: `--page`.

## Safe telemetry defaults

| Default ON | Default OFF (opt-in) |
| --- | --- |
| **Ads & ACR** | Recommendations & Promo, TV Plus autorun flags |
| **Analytics & Content Recognition** | Voice assistants and their sentinels/unit masks |
| **Telemetry sentinels (core)** — canalysis, PISA, context-aware | **SmartThings & IoT** (kept OFF by default) |
| **Telemetry service masks (core)** — session `/run` masks + stops | Health, Gaming & Ambient extras, Other telemetry |

Packages are only disabled with `pkgcmd -D -t app … --global`; no packages are uninstalled. Core protections (`org.tizen.*`, `com.samsung.tv.coba.*`, `com.samsung.tv.home.*`, launcher, DRM, YouTube, Privacy Choices, store, browser) are never disabled. `/run` unit masks are session-only; persistent sentinels are under `/opt/usr/share/systemd/system/`. Undo logs re-enable app rows, remove sentinels, restore autorun flag placeholders and clear `/run` masks. Home changes write the native `operation/main` value as UID 5001 plus `home_appid` and `startup_appid` in system and user buxton layers, with readback and previous-Home restore.

## How root, profiles and methods work

- Probe reads `GET http://<tv>:8001/api/v2/` and matches profiles by model/internal model and optional `firmware_contains`.
- Matching profiles contribute ordered methods; Auto tries verified before compatible/experimental, then method `priority`. The dispatcher logs `Root method plan: …` and tries each until uid=0 is verified. Unknown method IDs are skipped safely.
- `archive-root` is currently the implemented backend. It generates a fresh RSA key via OpenSSL, signs a one-file tar.gz, stages the payload/runtime config/public key/passwd/archive, injects `/usr/bin/dotnet …` through SDB, receives root output via the `/save` callback on host TCP 22000, and removes/verifies staging cleanup.
- Add TVs or software versions by placing TOML profiles in the OS config directory under `yktvroot/profiles/` (Linux: `~/.config/yktvroot/profiles/`). Full schema and backend guide: [docs/PROFILES.md](docs/PROFILES.md).

## Files and local data

- Config: `~/.config/yktvroot/config.toml` (selected TV host, SDB path, profile, signer command, timeouts).
- Device manager cache: `~/.config/yktvroot/manager.json` (saved TVs, active TV, cached device/app snapshots, activity, auto-refresh settings).
- External profiles: `~/.config/yktvroot/profiles/*.toml`.
- Signer: `~/.config/yktvroot/signer/sign.js` + bundled `tizenjs/` (extracted on demand).
- Private TV certificate bundle: `~/.config/yktvroot/private/tizenbrewInstallerConfig.json` (directory 0700, file 0600, never printed/logged). Keep it private.
- Signed widget outputs: `~/.local/share/yktvroot/signed/`.
- Telemetry undo logs: `~/.local/share/yktvroot/undo/` plus `/opt/usr/data/yktvroot-undo-<timestamp>.sh` on the TV.
- Windows/macOS use the platform config/data directories from the `dirs` crate.

No cloud service is contacted. Device manager pages use only local Tizen REST/DIAL endpoints (ports 8001 and 8080); root tools use only your network and host callback port 22000.

## Verification & limitations

- Automated: **36 unit tests pass**, `cargo clippy --all-targets` is clean, `cargo fmt` clean.
- Validation includes local-network discovery, cached device info, real read-only app status collection, archive-root proof/cleanup, telemetry dry-run and undo replay on compatible Tizen hardware. Release validation does not perform TV-modifying actions.
- Launch/Close actions follow documented Tizen REST/DIAL behavior but depend on your TV exposing each app endpoint; apps the TV does not expose show **Not found**.
- The Apps page uses 8 verified presets; a full installed-app list requires TV-side pairing approval, which this edition does not use.
- Archive-root requires Developer Mode, SDB reachability, Samsung `dotnet` with `cap_setgid,cap_sys_admin`, and a .NET 6 runtime. Root is volatile per command.
- `/run` unit masks are lost on reboot. Persistent package disables and sentinels survive reboot; re-run Telemetry after a reboot if session masks are desired.
- If `pkgcmd -i` is slow or hangs, the TV package manager may be busy with a boot-time background job; wait and retry.
- Widget signing uses the TV's existing Samsung developer certificate bundle; certificates can expire.
- Only the `archive-root` backend is implemented today. New backends can be added behind the profile/method dispatcher.

## License

Copyright © 2026 YouKnowChatta and YKTVRoot contributors.

YKTVRoot uses the [GNU General Public License version 3 only](LICENSE) (`GPL-3.0-only`). You can use and change it privately without publishing your changes.

If you distribute a fork, keep the [copyright and license notices](NOTICE) crediting YouKnowChatta, identify and date your changes, and license the fork under GPLv3. If you distribute a build, give recipients access to its complete corresponding source as described in section 6 of the GPL.

[Bundled components](THIRD_PARTY_NOTICES.md) keep their own licenses. Version 0.1.0 as originally released retains its [MIT license](https://github.com/YouKnowChatta/YKTVRoot/blob/v0.1.0/LICENSE).
