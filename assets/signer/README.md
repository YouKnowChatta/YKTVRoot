# Bundled WGT signer

- `sign.js` — YKTVRoot's local signer wrapper. It consumes the TV's existing Samsung developer certificate bundle from `~/.config/yktvroot/private/tizenbrewInstallerConfig.json` (provisioned over root from the TV, stored mode 0600, never logged) and writes a signed copy of a WGT.
- `tizenjs.tar.gz` — `reisxd/tizen.js` v1.0.1 with its runtime dependencies (GPL-3.0-only; see licenses inside the archive and upstream https://github.com/reisxd/tizen.js). It is extracted on demand to `~/.config/yktvroot/signer/tizenjs/` and run with the host's Node.js.

Signing is optional. Root, telemetry cleanup, scanning and installing already-signed widgets do not need Node.js.
