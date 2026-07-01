# Security Review — 2026-07-01

Commit scanned: `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`

**Findings:** 8 (no new findings in this scan)

## All tracked findings

- **Medium:** Remote-server daemon exposes unauthenticated local RPC for shell and file I/O
- **High:** Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC
- **Medium:** Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification
- **High:** Remote-server install tar path traversal enables arbitrary file write
- **Medium:** Linux AppImage auto-update downloads and executes binary without signature or integrity verification
- **High:** Skill resolver path traversal via relative --skill paths with parent-directory segments
- **High:** macOS autoupdate relaunch shell injection via WARP_CHANNEL_VERSIONS_PATH
- **High:** Windows MCP CLI server command injection via cmd.exe /c wrapping
