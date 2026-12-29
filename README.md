# YKTVRoot

YKTVRoot is a desktop app for the Samsung U8000F. You can see what's open on the TV, check its power state, launch or close apps from your computer, and use the root tools for temporary root access, a root shell, tracking control, and software management.

**The Samsung UN50U8000FBXZA running Tizen 9 is the only confirmed model so far.**

[Watch the launch video](https://github.com/YouKnowChatta/YKTVRoot/releases/download/v0.1.0/YKTVRoot-launch.mp4) · [View the app list](media/apps.png)

[![YKTVRoot showing the resolution, connection and power state of a sample TV](media/overview.png)](https://github.com/YouKnowChatta/YKTVRoot/releases/download/v0.1.0/YKTVRoot-launch.mp4)

The launch video shows the desktop manager with sample data and a live root demo on a Samsung U8000F. Network details are hidden in the video.

## Connect your U8000F

1. Turn on the TV and connect it to the same network as your computer.
2. Open YKTVRoot. With no saved TVs, it scans the local network by default. To scan again, open **Devices** and choose **Scan network**.
3. In **Devices**, check which TV is selected under **Saved TVs**. Choose **Select** to switch TVs or **Add by IP** if your TV is missing.
4. Open **Overview** and click **Refresh**. Check the TV name and power state.

## Open or close an app

Choose **Apps** and search for a name, or filter by **Video**, **Music**, or **Live**. Click **Launch** to open an app on the selected TV. The active app shows **On screen**. Click **Close** to quit it.

![Apps showing Netflix on screen and the Launch button beside each available app](media/apps.png)

YKTVRoot checks eight apps using the TV's local REST and DIAL interfaces. If you see **Not found**, check the TV's own Apps menu. The TV doesn't always report every installed app.

These controls work without root access or a companion app on the TV. The separate root tools can change system settings. You don't need them for the steps above.

## Remote control without pairing

Open **Remote** to wake a saved TV with Wake-on-LAN or send navigation, Home, Back, sound, playback and power-off keys. Key presses use the TV's root window-manager method and do not show a pairing prompt. Run **Root → Obtain root** first. Each press starts a fresh root run, so this is slower than a paired remote. Wake needs the TV's Wi-Fi MAC captured during a successful refresh. The TV's Developer Mode must allow this computer's IP, and SDB port 26101 must be reachable for key presses. The current confirmed key list does not include number keys or direct HDMI selection.

## Root tools

On the confirmed Samsung U8000F (UN50U8000FBXZA) running Tizen 9, the **Root** page can obtain temporary `uid=0` access, verify staging cleanup, and open a root shell. Use root tools only on a TV you own or are authorized to test.

1. Choose **Check root readiness** on **Overview** or **Devices**, then choose **Run probe**.
2. If Probe reports that Smart Development Bridge (SDB) port 26101 is closed, check the TV's Developer Mode and Host PC IP. Fully restart the TV and run Probe again. [Prepare the TV for SDB tools](docs/INSTALL.md#4-prepare-the-tv-for-sdb-tools).
3. When Probe shows **READY**, choose **Open Root**, then **Obtain root**.
4. After YKTVRoot verifies root, choose **Open Tracking** to scan TV state and run **Dry-run**. Choose **Open Software** to scan Home & Apps and preview package removal.

## Remove installed software

Open **Software → Scan Home & Apps**, select packages in **Remove installed software**, and choose **Preview removal**. The TV must report a package as removable, non-preloaded, writable and non-system before **Remove previewed** can remove it. YKTVRoot blocks the current Home, startup and known core UI packages. The TV may still refuse an uninstall, and the result shows that refusal. Uninstalling an app deletes its app data. For tracking and optional Samsung services that cannot be uninstalled, use **Tracking** to disable selected groups and save an undo log. [Samsung says preinstalled apps cannot be removed through its supported TV installation path](https://developer.samsung.com/smarttv/develop/faq/application-installation.html).

## Install the YKTV launcher

[YKTV](https://github.com/YouKnowChatta/YKTV) is a separate home screen for Samsung TVs running Tizen 9. To try it first, open the [browser demo](https://youknowchatta.github.io/YKTV/).

For a TV install, follow the [Tizen Studio instructions](https://github.com/YouKnowChatta/YKTV/blob/main/INSTALL.md#standard-developer-installation). Sign the widget with your Samsung TV certificate. In **Software**, drop the signed `.wgt` onto the YKTVRoot window or enter its path, choose **Inspect**, then **Install on TV**. Inspect flags an expired author certificate when OpenSSL is available; sign a fresh copy before installing. Scan again; when `YKTVLaunch.YKTV` appears, choose **Make YKTV Home** to set Home and startup. Keep the current Home working until the YKTV install and launch verify.

## Local data

YKTVRoot saves device details and recent activity on your computer. Before sharing a screenshot, hide the TV's address, Wi-Fi MAC, and device ID. **Settings → Clear cached data** clears device snapshots. Your saved TVs and activity history stay on the computer.

## License

Copyright © 2026 YouKnowChatta and YKTVRoot contributors.

The current source uses [GPLv3 only](LICENSE). See [NOTICE](NOTICE) and [third-party licenses](THIRD_PARTY_NOTICES.md). The original v0.1.0 release uses the [MIT license](https://github.com/YouKnowChatta/YKTVRoot/blob/v0.1.0/LICENSE).
