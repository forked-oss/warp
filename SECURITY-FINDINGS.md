# Application Security Review — warp

**Scan commit:** `bed77f744e8f68e7c00ac30e58f365d82ff4ef5a`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| medium | app/src/remote_server/server_model.rs | Remote-server daemon exposes unauthenticated local RPC for shell and file I/O |
| medium | app/src/app_services/linux/mod.rs | Unauthenticated local warp:// URI injection via D-Bus and Windows single-instance IPC |
| medium | crates/remote_server/src/install_remote_server.sh | Remote SSH extension install downloads and executes unsigned oz tarball without integrity verification |
| high | crates/remote_server/src/install_remote_server.sh | Remote-server install tar path traversal enables arbitrary file write |
| medium | app/src/autoupdate/linux.rs | Linux AppImage auto-update downloads and executes binary without signature or integrity verification |
| high | app/src/ai/skills/resolve_skill_spec.rs | Skill resolver path traversal via relative --skill paths with parent-directory segments |
| medium | app/src/autoupdate/mac.rs | macOS autoupdate relaunch shell injection via WARP_CHANNEL_VERSIONS_PATH |
| medium | app/src/ai/mcp/templatable_manager/native.rs | Windows MCP CLI server command injection via cmd.exe /c wrapping |
| medium | app/src/ai/mcp/templatable_manager/native.rs | MCP HTTP SSE transport lacks SSRF protections on configured URLs |

Findings tracked in automation memory (`warp---flagged-vulnerabilities.json`).
