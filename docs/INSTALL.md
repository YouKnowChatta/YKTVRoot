# Installing YKTVRoot v0.1.0

YKTVRoot has three kinds of requirements:

1. **Bundled** — TV payloads, HomeRouting helper, signer library. Included in the app/repository; nothing to install.
2. **Host tools** — OpenSSL and Samsung SDB are required for root/Home/Telemetry tools. Node.js and the TV certificate bundle are optional and only needed for signing unsigned `.wgt` widgets.
3. **Build tools** — only needed if you build from source instead of downloading a release binary.

## 1. Release binary (Linux x86-64)

1. Download `yktvroot-v0.1.0-linux-x86_64.tar.gz` (and `SHA256SUMS.txt`) from the GitHub Releases page.
2. Verify and install:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf yktvroot-v0.1.0-linux-x86_64.tar.gz
install -m 755 yktvroot-v0.1.0-linux-x86_64/yktvroot ~/.local/bin/yktvroot
yktvroot
```

3. Make sure `~/.local/bin` is on your `PATH`. The binary needs a graphical desktop with Wayland or X11/OpenGL.

### Linux desktop entry

```sh
mkdir -p ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps
cat > ~/.local/share/applications/yktvroot.desktop <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=YKTVRoot
Comment=Samsung Tizen TV manager, root and telemetry toolkit
Exec=/home/YOUR_USER/.local/bin/yktvroot
Icon=yktvroot
Terminal=false
Categories=Utility;
StartupNotify=true
StartupWMClass=yktvroot
EOF
update-desktop-database ~/.local/share/applications 2>/dev/null || true
```

Replace `/home/YOUR_USER` with your home directory. You can use any icon name/file; the app has no external icon dependency.

## 2. Install host tools

### OpenSSL (required for root/Home/Telemetry)

Used to generate an ephemeral RSA-2048 key and sign the tar.gz that Samsung's archive launcher verifies.

- **Arch / Manjaro:** `sudo pacman -S --needed openssl`
- **Debian / Ubuntu / Mint:** `sudo apt update && sudo apt install -y openssl`
- **Fedora / RHEL / Rocky:** `sudo dnf install -y openssl`
- **openSUSE:** `sudo zypper install -y openssl`
- **Alpine:** `sudo apk add openssl`
- **macOS:** `xcode-select --install` (provides OpenSSL) or `brew install openssl@3`
- **Windows:** `winget install --id ShiningLight.OpenSSL.Light -e` or install from <https://slproweb.com/products/Win32OpenSSL.html>; ensure the `bin` directory is on `PATH`.

Restart YKTVRoot after installing so it sees updated `PATH`.

### Samsung SDB (required for root/Home/Telemetry)

SDB is Samsung's proprietary Smart Development Bridge. It is not bundled or redistributed; install it from Samsung/Tizen:

- Tizen Studio downloads: <https://developer.tizen.org/development/tizen-studio/download>
- Linux x86-64 standalone SDB package (no full IDE needed):

```sh
curl -fLO https://download.tizen.org/sdk/tizenstudio/official/binary/sdb_4.2.36_ubuntu-64.zip
printf '%s  %s\n' \
  addf825e1a886a9f220cb3d287e74438cae0ffafe5821b9baca9d4f6c7de5124 \
  sdb_4.2.36_ubuntu-64.zip | sha256sum -c -
unzip -o sdb_4.2.36_ubuntu-64.zip
install -m 755 sdb-pkg/data/tools/sdb ~/.local/bin/sdb
sdb version
```

The standalone package is x86-64 only. On Linux ARM64 use Tizen Studio or an x86-64 environment.

- **macOS:** install Tizen Studio, then add its tools folder to `PATH`:
  `echo 'export PATH="$HOME/tizen-studio/tools:$PATH"' >> ~/.zshrc && source ~/.zshrc && sdb version`
- **Windows:** install Tizen Studio for Windows, then add `C:\tizen-studio\tools` to `PATH` (or set the `sdb.exe` path in YKTVRoot Settings).

YKTVRoot searches `SDB` env var, `--sdb`, `PATH`, the app folder/bin, `~/.local/bin`, `~/.local/share/yktvroot`, Tizen Studio folders and the path saved in Settings.

### Node.js (optional — signing unsigned widgets only)

Runs the bundled `tizen.js` signer for `.wgt` files using the TV's existing Samsung developer certificates. Not needed for device manager, probing, root, telemetry, Home switching or installing already-signed widgets.

- **Arch:** `sudo pacman -S --needed nodejs npm`
- **Debian/Ubuntu:** `sudo apt update && sudo apt install -y nodejs npm`
- **Fedora:** `sudo dnf install -y nodejs npm`
- **macOS:** `brew install node`
- **Windows:** `winget install --id OpenJS.NodeJS.LTS -e`
- Or download LTS from <https://nodejs.org/en/download>.

The signer library is bundled; on first provisioning/signing it extracts to `~/.config/yktvroot/signer/`. The TV certificate bundle can be provisioned after root: **Settings → TV tools & connection → Provision certs**, or:

```sh
yktvroot --host <TV_IP> home provision-certs
```

The bundle is stored privately (mode 0600) and never printed/logged. Certificates can expire; replace them if signing fails after expiry.

## 3. Build from source

Install Rust stable (1.95+ tested) via <https://rustup.rs>. You also need a C compiler/linker and the graphics libraries used by `eframe`/`wgpu`/`glow`.

### Linux (Debian/Ubuntu)

```sh
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev \
  libwayland-dev libxkbcommon-dev libx11-dev libxi-dev \
  libxcursor-dev libxrandr-dev libxinerama-dev \
  libgl1-mesa-dev libegl1-mesa-dev
git clone https://github.com/YouKnowChatta/YKTVRoot.git
cd YKTVRoot
cargo build --release
./target/release/yktvroot
```

### Linux (Arch)

```sh
sudo pacman -S --needed base-devel pkgconf openssl wayland libxkbcommon \
  libx11 libxi libxcursor libxrandr libxinerama mesa
git clone https://github.com/YouKnowChatta/YKTVRoot.git
cd YKTVRoot
cargo build --release
./target/release/yktvroot
```

### Linux (Fedora)

```sh
sudo dnf install -y gcc gcc-c++ make pkgconf-pkg-config openssl-devel \
  wayland-devel libxkbcommon-devel libX11-devel libXi-devel \
  libXcursor-devel libXrandr-devel libXinerama-devel \
  mesa-libGL-devel mesa-libEGL-devel
git clone https://github.com/YouKnowChatta/YKTVRoot.git
cd YKTVRoot
cargo build --release
./target/release/yktvroot
```

### macOS

Install Xcode Command Line Tools (`xcode-select --install`) and Rust (`rustup`), then:

```sh
git clone https://github.com/YouKnowChatta/YKTVRoot.git
cd YKTVRoot
cargo build --release
./target/release/yktvroot
```

Install OpenSSL and Samsung SDB as described above.

### Windows

1. Install Rust (MSVC toolchain) from <https://rustup.rs> and the Visual Studio Build Tools with the **Desktop development with C++** workload.
2. Clone and build in PowerShell:

```powershell
git clone https://github.com/YouKnowChatta/YKTVRoot.git
cd YKTVRoot
cargo build --release
.\target\release\yktvroot.exe
```

3. Install OpenSSL (`winget install --id ShiningLight.OpenSSL.Light -e`) and Samsung SDB/Tizen Studio, or open **Settings → System & tools** for exact commands.

## 4. Prepare the TV for SDB tools

1. Connect the TV and computer to the same home LAN.
2. On the TV: **Apps → App Settings**, enter PIN `12345`.
3. Enable **Developer Mode**.
4. Set **Host PC IP** to this computer's LAN IP address (shown in YKTVRoot Probe/Settings).
5. Fully power-cycle the TV. If standby does not restart it, unplug it for about a minute and reconnect. Do not interrupt an update or active use.

If `sdbd.service` is not running after a reboot on modified Tizen TVs, SDB port 26101 may stay closed; the app's Probe report will show this. Device manager pages (Overview/Devices/Apps/Activity) do not need SDB or root.

## 5. First launch

1. Turn on the TV and run `yktvroot` on a computer on the same network. With no saved TVs, the app scans the local network by default.
2. Open **Devices** and confirm the selected TV under **Saved TVs**. Use **Scan network** to rescan or **Add by IP** to add a TV manually.
3. To use root tools, choose **Check root readiness**, then **Run probe**. If Probe reports missing tools, open **Settings → System & tools**.
4. If Probe reports a closed Smart Development Bridge (SDB) port, follow [the TV setup steps](#4-prepare-the-tv-for-sdb-tools) and run Probe again.
5. When Probe shows **READY**, choose **Open Root**, then **Obtain root**. Root access is temporary. Each root command requests it again.
6. After YKTVRoot verifies root, choose **Open Tracking**. Select **Scan TV state**, then **Dry-run** to review tracking changes. For software removal, choose **Open Software**, select **Scan Home & Apps**, select packages under **Remove installed software**, and choose **Preview removal**.

For CLI usage, profiles, safety defaults and telemetry details see the main [README](../README.md) and [docs/PROFILES.md](PROFILES.md).
