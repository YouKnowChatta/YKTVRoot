# Profiles, TVs, software versions and root methods

YKTVRoot is built so new TVs and new firmware/software versions are data, not UI code. A **profile** describes one TV family/software version, its verification status, and an ordered list of **root methods** to try.

## How Auto matching works

With `profile = "auto"` (the default):

1. YKTVRoot reads the TV identity from `http://<tv>:8001/api/v2/` (`modelName`, internal `model`, `firmwareVersion`, `OS`).
2. It finds every non-generic profile whose `models` / `internal_models` match. If the profile has `firmware_contains`, it must be empty, match the reported firmware, or the TV must report `firmwareVersion: "Unknown"` (unknown firmware keeps the profile eligible but ranks it lower).
3. Matching profiles are ranked by: exact firmware match, exact model, exact internal model, status (`verified` > `compatible` > `experimental`).
4. **All methods from all matching profiles are collected into one ordered plan**: status rank first, then each method's `priority` (lower first), then profile score. Duplicate `method id + runtime` pairs are collapsed.
5. When a root command runs, YKTVRoot logs the plan (`Root method plan: ...`) and tries each method in order. The first method that returns an authenticated `uid=0` proof wins; failed methods are logged and the next one is tried. If no specific profile matches a Tizen TV, the generic `experimental` profile's methods are used.
6. Telemetry, Home & Apps, provisioning and root-shell commands all use the same method plan and re-prove root on every call.

## Profile schema (`*.toml`)

Built-in profiles live in `profiles/`. User profiles live in the OS config directory under `yktvroot/profiles/` (Linux: `~/.config/yktvroot/profiles/`; Windows: `%APPDATA%\yktvroot\profiles\`; macOS: `~/Library/Application Support/yktvroot/profiles/`). An external file with the same `id` replaces the built-in profile.

```toml
id = "samsung-tizen9-mynewtv-fw1"       # unique id
name = "Samsung MyNewTV (Tizen 9, FW1)"
status = "experimental"                 # verified | compatible | experimental
models = ["UN55XXXXXXX"]                # API modelName values (case-insensitive); "*" only for generic
internal_models = ["25_XXXX"]           # API internal model values
firmware_contains = ["T-XXXX"]          # optional firmwareVersion substrings; empty = any version
tizen_major = 9                         # informational
notes = "What was tried, what is verified, known limitations."
source = "Test date and evidence path"
# Optional: default telemetry selection for this profile
telemetry_groups = ["ads", "analytics", "markers", "masks"]

[[methods]]
id = "archive-root"                     # backend id implemented by the app
runtime = "6.0"
priority = 10                           # lower = tried first
payload = ""                            # optional future payload selector/path
firmware_contains = []                  # optional per-method firmware filter
notes = "Signed archive launcher via SDB."
```

Legacy single-method profiles with top-level `backend = "archive-root"` and `runtime = "6.0"` are still accepted when `methods` is omitted.

### Same model, different software versions

Add another profile with the same `models`/`internal_models` and a different `firmware_contains`, e.g.:

- `un50u8000f-fw-unknown.toml` — verified on the current TV where `firmwareVersion` reports `Unknown` (no firmware filter).
- `un50u8000f-fw-t-xxxx.toml` — verified on a later firmware reporting `T-XXXX...`; put it first via status/score, and list the methods known to work on that firmware. Keep the older profile for older versions.

When firmware is known, only matching firmware-constrained profiles plus unconstrained model profiles contribute methods. When firmware is `Unknown`, all model-matching profiles are eligible, with constrained ones ranked lower so unconstrained verified methods run first unless you select a profile manually.

## Root method IDs and adding new backends

The method dispatcher lives in `src/archive_root.rs` (`archive_root_exec`). Currently implemented:

| Method id | Runtime | Notes |
| --- | --- | --- |
| `archive-root` | `6.0` (also accepts `3.1` in the generated runtime config) | SVE-2025-50109 SDB package-name injection → signed tar staged to `/home/owner/share/tmp/sdk_tools/on-demand/` → `/usr/sbin/sdbd-tarlauncher` → uid=0 `launch.sh`; output returns via `/save` callback on host TCP 22000; staging is cleaned and verified absent. |

Unknown method IDs are logged as “not implemented in this build” and skipped, so a profile can list future methods (for example a browser physmap route) without breaking current fallback order. To add a backend:

1. Implement an execution function returning `RootProof` with an authenticated `uid=0` proof and cleanup report.
2. Add a `match method.id.as_str()` arm in `archive_root_exec` and include the method result in `RootProof.method` (for example `my-backend@1.0`).
3. Add `[[methods]]` entries to the relevant profiles with priority/status/firmware filters.
4. Add unit tests for ordering/fallback and record live evidence in the profile `notes`/`source`.

## Adding a TV

1. On a TV you own/are authorized to test, run `yktvroot discover` (or the GUI network scan), select the TV, and run Probe.
2. If no specific profile matches, Probe uses the generic experimental profile and lists its method plan.
3. After a verified root proof, add a specific profile as `experimental` with the model/internal model, exact evidence and limitations.
4. Test telemetry scan/dry-run before applying anything. Only change status to `verified` after root, cleanup, telemetry preview and (optionally) Home & Apps have been proven on that exact TV and firmware.
5. Put the TOML in the external profiles directory (or `profiles/` for a built-in contribution) and click **Reload profiles** in the GUI or run `yktvroot profiles`.
