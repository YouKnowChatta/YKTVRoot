# Third-party notices

YKTVRoot’s own code uses the [GNU GPL version 3 only](LICENSE). Each bundled component keeps the license listed below.

| Component | Location | License | Purpose |
| --- | --- | --- | --- |
| `SamsungTvArchiveRoot.dll` from `chris-ritsen/samsung-tv-root` v0.0.13 | `assets/payloads/common/` | Unlicense (public domain) | Managed payload staged during archive-root commands; runs `launch.sh` as uid=0 via Samsung's signed-archive launcher. |
| `HomeRouting.dll` / `HomeRouting.runtimeconfig.json` / `HomeRouting.deps.json` | `assets/home/` | GPL-3.0-only (this project) | .NET 6 helper that reads/assigns the native Tizen Home operation as UID 5001. Source is included as `HomeRouting.Program.cs.txt`. |
| `reisxd/tizen.js` v1.0.1 with its runtime npm dependencies | `assets/signer/tizenjs.tar.gz` | GPL-3.0-only (licenses included in the archive) | Pure-JS signer used to sign `.wgt` home-screen widgets with the TV's existing Samsung developer certificates. Extracted on demand; not linked into the Rust binary. |

Not bundled:

- **Samsung SDB** — proprietary Samsung/Tizen software. YKTVRoot detects it on PATH/Tizen Studio folders and shows OS-specific install guidance instead of redistributing it.
- **OpenSSL**, **Node.js** — external host tools; YKTVRoot detects them and shows OS-specific install commands.
- Streamed/custom widgets (Coast, YKTV, TizenTube etc.) remain the property of their authors.
